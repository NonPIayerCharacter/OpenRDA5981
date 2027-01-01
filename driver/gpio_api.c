#include "FreeRTOS.h"
/* mbed Microcontroller Library
 * Copyright (c) 2006-2013 ARM Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "mbed_assert.h"
#include "gpio_api.h"
#include "pinmap.h"
#include "rda_ccfg_api.h"
#include "stddef.h"

static const PinMap PinMap_GPIO[] = {
    {PB_0, (GPIO_0 |  0), 0},
    {PB_1, (GPIO_0 |  1), 0},
    {PB_2, (GPIO_0 |  2), 0},
    {PB_3, (GPIO_0 |  3), 0},
    {PB_4, (GPIO_0 |  4), 0},
    {PB_5, (GPIO_0 |  5), 0},
    {PB_6, (GPIO_0 |  6), 0},
    {PB_7, (GPIO_0 |  7), 0},
    {PB_8, (GPIO_0 |  8), 0},
    {PB_9, (GPIO_0 |  9), 0},
    {PA_8, (GPIO_0 | 10), 0},
    {PA_9, (GPIO_0 | 11), 0},
    {PC_0, (GPIO_0 | 12), 1},
    {PC_1, (GPIO_0 | 13), 1},
    {PC_2, (GPIO_0 | 14), 0},
    {PC_3, (GPIO_0 | 15), 0},
    {PC_4, (GPIO_0 | 16), 0},
    {PC_5, (GPIO_0 | 17), 0},
    {PC_6, (GPIO_0 | 18), 0},
    {PC_7, (GPIO_0 | 19), 0},
    {PC_8, (GPIO_0 | 20), 0},
    {PC_9, (GPIO_0 | 21), 0},
    {PD_0, (GPIO_0 | 22), 0},
    {PD_1, (GPIO_0 | 23), 0},
    {PD_2, (GPIO_0 | 24), 0},
    {PD_3, (GPIO_0 | 25), 0},
    {PA_0, (GPIO_0 | 26), 1},
    {PA_1, (GPIO_0 | 27), 1},
    {PA_2, (GPIO_0 | 14), 1},
    {PA_3, (GPIO_0 | 15), 1},
    {PA_4, (GPIO_0 | 16), 1},
    {PA_5, (GPIO_0 | 17), 1},
    {PA_6, (GPIO_0 | 18), 1},
    {PA_7, (GPIO_0 | 19), 1},
    {NC,   NC,            0}
};

#define PER_BITBAND_ADDR(reg, bit)      (uint32_t *)(RDA_PERBTBND_BASE + (((uint32_t)(reg)-RDA_PER_BASE)<<5U) + (((uint32_t)(bit))<<2U))

PinName gpio_pinname(int pin_n) {
    MBED_ASSERT(pin_n < GPIO_NUM);
    return PinMap_GPIO[pin_n].pin;
}

uint32_t gpio_set(PinName pin) {
    MBED_ASSERT(pin != (PinName)NC);
    uint32_t func = 0;
    uint32_t idx  = 0;

    func = pinmap_function(pin, PinMap_GPIO);
    idx  = pinmap_peripheral(pin, PinMap_GPIO) & 0x001F;
    pin_function(pin, func);

    return idx;
}

void gpio_init(gpio_t *obj, PinName pin) {
    uint32_t gpio_idx   = 0;

    obj->pin = pin;
    if (pin == (PinName)NC)
        return;

    gpio_idx = gpio_set(pin);

    if((6U <= gpio_idx) && (9U >= gpio_idx)) {
        rda_ccfg_gp((unsigned char)gpio_idx, 0x01U);
    }

    obj->reg_out = PER_BITBAND_ADDR(&RDA_GPIO->DOUT, gpio_idx);
    obj->reg_in  = PER_BITBAND_ADDR(&RDA_GPIO->DIN, gpio_idx);
    obj->reg_dir = PER_BITBAND_ADDR(&RDA_GPIO->DIR, gpio_idx);
}

void gpio_mode(gpio_t *obj, PinMode mode) {
    pin_mode(obj->pin, mode);
}

// Since U05, GPIO 2/3/8/14/15/16/17/20/21 have inverted direction bits.
static uint32_t gpio_input_dir(uint32_t index) {
    return !(rda_ccfg_hwver() >= 5 && (0x0033C10CUL & (1UL << index)));
}

void gpio_dir(gpio_t *obj, PinDirection direction) {
    MBED_ASSERT(obj->pin != (PinName)NC);
    uint32_t index = pinmap_peripheral(obj->pin, PinMap_GPIO) & 0x001F;
    *obj->reg_dir = gpio_input_dir(index) ^ (direction != PIN_INPUT);
}

/* INTCTRL has separate enable, status and write-one-to-clear fields for
 * two channels sharing one vector. Bit 16 is the independent wake flag. */
#define GPIO_BOTH(ch)    (1UL << (ch))
#define GPIO_RISING(ch)  (1UL << (2 + (ch)))
#define GPIO_ENABLE(ch)  (1UL << (6 + (ch)))
#define GPIO_WAKE        (1UL << 16)
#define GPIO_ACK(ch)     (1UL << (17 + (ch)))
#define GPIO_PENDING(ch) (1UL << (21 + (ch)))
#define GPIO_W1C         (GPIO_WAKE | GPIO_ACK(0) | GPIO_ACK(1))

static struct {
    gpio_t *owner;
    void (*callback)(void *);
    void *arg;
    uint32_t selector;
    uint32_t generation;
} channels[CHANNEL_NUM];

int gpio_irq_selector(int index) {
    /* QFN40 lacks IO10/11. IO14..21 have no IRQ routing. The five-bit
     * INTSEL fields can reach all six upper pads, unlike PWRCTRL. */
    if ((index >= 0 && index <= 9) || index == 12 || index == 13)
        return index;
    if (index >= 22 && index < GPIO_NUM)
        return index - 8;
    return -1;
}

static void handle_interrupt_in(void) {
    uint32_t ctrl = RDA_GPIO->INTCTRL;
    uint32_t ack = ctrl & GPIO_WAKE;
    uint32_t generation[CHANNEL_NUM];

    /* Acknowledge the entire snapshot before callbacks. DIN may already
     * have changed again by the time a short pulse is serviced. */
    for (unsigned ch = 0; ch < CHANNEL_NUM; ch++) {
        generation[ch] = channels[ch].generation;
        if (ctrl & GPIO_PENDING(ch))
            ack |= GPIO_ACK(ch);
    }
    if (!ack)
        return;
    RDA_GPIO->INTCTRL = (ctrl & ~(GPIO_W1C | GPIO_PENDING(0) | GPIO_PENDING(1))) | ack;
    __DSB();

    for (unsigned ch = 0; ch < CHANNEL_NUM; ch++) {
        /* A previous callback may have released or reassigned its peer. */
        if ((ctrl & GPIO_PENDING(ch)) && (ctrl & GPIO_ENABLE(ch)) &&
            channels[ch].owner && generation[ch] == channels[ch].generation)
            channels[ch].callback(channels[ch].arg);
    }
}

/* Called with interrupts masked. Disable the target before changing its
 * route and polarity. Never acknowledge a peer or clear a shared pending
 * NVIC interrupt while the other channel is armed. */
static void gpio_irq_configure(unsigned ch) {
    gpio_t *obj = channels[ch].owner;
    uint32_t ctrl = RDA_GPIO->INTCTRL & ~(GPIO_W1C | GPIO_PENDING(ch) |
                    GPIO_BOTH(ch) | GPIO_RISING(ch) | GPIO_ENABLE(ch));
    uint32_t shift = 5 * ch;
    uint32_t selector = obj ? channels[ch].selector : 0x1FUL;

    channels[ch].generation++;
    RDA_GPIO->INTCTRL = ctrl;
    /* Keep the unused selectors disconnected as in the vendor setup. */
    RDA_GPIO->INTSEL = (RDA_GPIO->INTSEL & ~(0x1FUL << shift)) |
                       (selector << shift) | (0x3FFUL << 10);
    if (obj && obj->flagR)
        ctrl |= obj->flagF ? GPIO_BOTH(ch) : GPIO_RISING(ch);
    RDA_GPIO->INTCTRL = ctrl | GPIO_ACK(ch);
    if (!(ctrl & (GPIO_ENABLE(0) | GPIO_ENABLE(1)))) {
        NVIC_DisableIRQ(GPIO_IRQn);
        NVIC_ClearPendingIRQ(GPIO_IRQn);
    }
    if (obj && (obj->flagR || obj->flagF)) {
        RDA_GPIO->INTCTRL = ctrl | GPIO_ENABLE(ch);
        NVIC_EnableIRQ(GPIO_IRQn);
    }
    __DSB();
}

int gpio_irq_init(gpio_t *obj, uint32_t handler, uint32_t arg) {
    if (!obj || !handler)
        return -1;

    int index;
    for (index = 0; index < GPIO_NUM; index++)
        if (PinMap_GPIO[index].pin == obj->pin)
            break;
    int selector = gpio_irq_selector(index);
    if (selector < 0)
        return -1;

    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    unsigned ch = CHANNEL_NUM;
    for (unsigned i = 0; i < CHANNEL_NUM; i++) {
        if (channels[i].owner == obj) {
            ch = i;
        } else if (!channels[i].owner) {
            if (ch == CHANNEL_NUM)
                ch = i;
        } else if (channels[i].selector == (uint32_t)selector) {
            /* Do not attach a second object to an already claimed pad. */
            ch = CHANNEL_NUM;
            break;
        }
    }
    if (ch == CHANNEL_NUM) {
        __set_PRIMASK(mask);
        return -1;
    }

    obj->ch = ch;
    obj->flagR = obj->flagF = 0;
    channels[ch].owner = obj;
    channels[ch].callback = (void (*)(void *))handler;
    channels[ch].arg = (void *)arg;
    channels[ch].selector = selector;
    gpio_irq_configure(ch);
    NVIC_SetVector(GPIO_IRQn, (uint32_t)handle_interrupt_in);
    NVIC_SetPriority(GPIO_IRQn, configLIBRARY_LOWEST_INTERRUPT_PRIORITY);
    __set_PRIMASK(mask);
    return 0;
}

void gpio_irq_free(gpio_t *obj) {
    if (!obj)
        return;
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    for (unsigned ch = 0; ch < CHANNEL_NUM; ch++) {
        if (channels[ch].owner != obj)
            continue;
        channels[ch].owner = NULL;
        channels[ch].callback = NULL;
        channels[ch].arg = NULL;
        obj->ch = CHANNEL_NUM;
        obj->flagR = obj->flagF = 0;
        gpio_irq_configure(ch);
        break;
    }
    __set_PRIMASK(mask);
}

void gpio_irq_set(gpio_t *obj, gpio_irq_event event, uint32_t enable) {
    if (!obj || event == IRQ_NONE || event > IRQ_BOTH)
        return;
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    for (unsigned ch = 0; ch < CHANNEL_NUM; ch++) {
        if (channels[ch].owner != obj)
            continue;
        uint8_t rise = (event & IRQ_RISE) ? !!enable : obj->flagR;
        uint8_t fall = (event & IRQ_FALL) ? !!enable : obj->flagF;
        if (rise != obj->flagR || fall != obj->flagF) {
            obj->flagR = rise;
            obj->flagF = fall;
            gpio_irq_configure(ch);
        }
        break;
    }
    __set_PRIMASK(mask);
}

void gpio_irq_enable() {
    NVIC_EnableIRQ(GPIO_IRQn);
}

void gpio_irq_disable() {
    NVIC_DisableIRQ(GPIO_IRQn);
}
