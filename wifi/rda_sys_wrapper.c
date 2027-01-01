#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <FreeRTOS.h>
#include <task.h>
#include <semphr.h>
#include <timers.h>

#include <errno.h>
#include "rda5981.h"
#include "rda_def.h"
#include "core_cm4.h"
#include "cmsis_nvic.h"

#define NO_ERR  0
#define ERR     -1

//#define RDA_SYS_DEBUG
#ifdef RDA_SYS_DEBUG
#define RDA_SYS_PRINT(fmt, ...) do {\
            printf(fmt, ##__VA_ARGS__);\
    } while (0)
#else
#define RDA_SYS_PRINT(fmt, ...)
#endif

static inline BaseType_t rda_in_isr(void)
{
    return (__get_IPSR() != 0U) ? pdTRUE : pdFALSE;
}

/**
 * @brief     : get current time in units of micro second
 * @param[in] :
 * @param[out]:
 * @return    : return time value with uint32 type
 */
uint64_t rda_get_cutime_ms(void)
{
    return ((uint64_t)xTaskGetTickCount() * 1000) /*/ configTICK_RATE_HZ*/;
}

typedef struct
{
    TimerHandle_t timer;
    void (*usecb)(void*, void*);
    void* usearg;
} rda_timer;

static void rda_timewrapper(TimerHandle_t xTimer)
{

    taskENTER_CRITICAL();
    rda_timer *ctx = pvTimerGetTimerID(xTimer);
    void (*callback)(void *, void *) = ctx ? ctx->usecb : NULL;
    void *arg = ctx ? ctx->usearg : NULL;
    taskEXIT_CRITICAL();
    if (callback)
        callback(xTimer, arg);
}

r_u64 rda_get_cur_time_ms(r_void)
{

    TickType_t ticks = rda_in_isr() ? xTaskGetTickCountFromISR() : xTaskGetTickCount();
    return ((uint64_t)ticks * 1000U) / configTICK_RATE_HZ;
}

/* The RDA API reserves UINT32_MAX for an indefinite wait. */
static TickType_t rda_wait_ticks(uint32_t ms)
{
    if (ms == UINT32_MAX)
        return portMAX_DELAY;
    uint64_t ticks = ((uint64_t)ms * configTICK_RATE_HZ + 999U) / 1000U;
    return ticks >= portMAX_DELAY ? portMAX_DELAY - 1U : (TickType_t)ticks;
}

void* rda_alarm_create(void* func, uint32_t data)
{

    rda_timer* ctx;

    ctx = (rda_timer*)pvPortMalloc(sizeof(rda_timer));
    if(ctx == NULL)
    {
        return NULL;
    }

    ctx->usecb = (void (*)(void*, void*))func;
    ctx->usearg = (void*)data;

    ctx->timer = xTimerCreate(
        "RDA",
        pdMS_TO_TICKS(1000),
        pdFALSE,
        ctx,
        rda_timewrapper);

    if(ctx->timer == NULL)
    {
        vPortFree(ctx);
        return NULL;
    }

    return ctx;
}

/**
 * @brief     : delete an alarm with given handle, then reset the handle
 * @param[in] : *handle(pointer to the timer structure)
 * @param[out]: **handle(address of the handle variable)
 * @return    :
 */
int32_t rda_alarm_delete(void* handle)
{

    rda_timer* ctx = (rda_timer*)handle;

    if (!ctx || rda_in_isr())
        return ERR;

    /* Deletion is queued. Detach the callback context before making
       the command visible to the timer service task. */
    taskENTER_CRITICAL();
    vTimerSetTimerID(ctx->timer, NULL);
    if (xTimerDelete(ctx->timer, 0) != pdPASS) {
        vTimerSetTimerID(ctx->timer, ctx);
        taskEXIT_CRITICAL();
        return ERR;
    }
    taskEXIT_CRITICAL();
    vPortFree(ctx);
    return NO_ERR;
}

/* timer for fw */
int32_t rda_alarm_delete_fw(void **rdaalarm)
{

    int32_t res = rda_alarm_delete((void *)*rdaalarm);
    if (res == NO_ERR) *rdaalarm = NULL;
    return res;
}

/**
 * @brief     : start an alarm, raise a function call after given timeout delay
 * @param[in] : handle(pointer to the timer structure)/timeout(micro second)
 * @param[out]:
 * @return    :
 */
int32_t rda_alarm_start(void* handle, uint32_t timeout_ms)
{

    rda_timer* ctx = (rda_timer*)handle;

    if(ctx == NULL || rda_in_isr())
        return ERR;

    /* A period change already starts an inactive one-shot. */
    TickType_t ticks = rda_wait_ticks(timeout_ms);
    if (xTimerChangePeriod(ctx->timer, ticks ? ticks : 1, 0) != pdPASS)
        return ERR;
    return NO_ERR;
}

/**
 * @brief     : stop an alarm, will not raise a function call any more
 * @param[in] : handle(pointer to the timer structure)
 * @param[out]:
 * @return    :
 */
int32_t rda_alarm_stop(void* handle)
{

    rda_timer* ctx = (rda_timer*)handle;

    if (!ctx || rda_in_isr()) return ERR;
    return (xTimerStop(ctx->timer, 0) == pdPASS)
        ? NO_ERR
        : ERR;
}



/* Semaphore */
void* rda_sem_create(uint32_t count)
{

    SemaphoreHandle_t sem;

    if(count == 0)
        sem = xSemaphoreCreateBinary();
    else
        sem = xSemaphoreCreateCounting(255, count);

    return (void*)sem;
}


int32_t rda_sem_wait(void* sem, uint32_t timeout_ms)
{

    /* Cannot block in ISR */
    if(rda_in_isr())
        return ERR;

    return (xSemaphoreTake((SemaphoreHandle_t)sem,
        rda_wait_ticks(timeout_ms)) == pdTRUE)
        ? NO_ERR
        : ERR;
}


int32_t rda_sem_release(void* sem)
{

    if(rda_in_isr())
    {
        BaseType_t higher_priority_task_woken = pdFALSE;

        if(xSemaphoreGiveFromISR((SemaphoreHandle_t)sem,
            &higher_priority_task_woken) != pdTRUE)
        {
            return ERR;
        }

        portYIELD_FROM_ISR(higher_priority_task_woken);
        return NO_ERR;
    }

    return (xSemaphoreGive((SemaphoreHandle_t)sem) == pdTRUE)
        ? NO_ERR
        : ERR;
}


int32_t rda_sem_delete(void* sem)
{

    /* Deleting kernel objects from ISR is not supported */
    if(rda_in_isr())
        return ERR;

    vSemaphoreDelete((SemaphoreHandle_t)sem);
    return NO_ERR;
}

/* Queue */
typedef struct
{
    QueueHandle_t queue;
    uint32_t msg_size;
} rda_queue_handle;


void* rda_queue_create(uint32_t max_msg, uint32_t msg_size)
{

    rda_queue_handle* h;

    h = pvPortMalloc(sizeof(*h));

    if(h == NULL)
        return NULL;

    h->queue = xQueueCreate(max_msg, msg_size);

    if(h->queue == NULL)
    {
        vPortFree(h);
        return NULL;
    }

    h->msg_size = msg_size;

    return h;
}


int32_t rda_queue_send(void* handler,
    uint32_t msg,
    uint32_t timeout_ms)
{

    rda_queue_handle* h = (rda_queue_handle*)handler;

    if(h == NULL)
        return ERR;

    if(rda_in_isr())
    {
        BaseType_t higher_priority_task_woken = pdFALSE;

        if(xQueueSendFromISR(h->queue,
            (void*)msg,
            &higher_priority_task_woken) != pdPASS)
        {
            return ERR;
        }

        portYIELD_FROM_ISR(higher_priority_task_woken);
        return NO_ERR;
    }

    return (xQueueSend(h->queue,
        (void*)msg,
        rda_wait_ticks(timeout_ms)) == pdPASS)
        ? NO_ERR
        : ERR;
}

int32_t rda_queue_recv(void* handler,
    uint32_t msg,
    uint32_t timeout_ms)
{

    rda_queue_handle* h = (rda_queue_handle*)handler;

    if(h == NULL)
        return ERR;

    /* Queue receive from ISR exists, but blocking is impossible */
    if(rda_in_isr())
    {
        BaseType_t higher_priority_task_woken = pdFALSE;

        if(xQueueReceiveFromISR(h->queue,
            (void*)msg,
            &higher_priority_task_woken) != pdPASS)
        {
            return ERR;
        }

        portYIELD_FROM_ISR(higher_priority_task_woken);
        return NO_ERR;
    }

    return (xQueueReceive(h->queue,
        (void*)msg,
        rda_wait_ticks(timeout_ms)) == pdPASS)
        ? NO_ERR
        : ERR;
}


int32_t rda_queue_free(void* handler)
{

    rda_queue_handle* h = (rda_queue_handle*)handler;

    if(h == NULL || rda_in_isr())
        return ERR;

    vQueueDelete(h->queue);
    vPortFree(h);

    return NO_ERR;
}

/* Mutex */
/* Mutex */
void* rda_mutex_create(void)
{

    return (void*)xSemaphoreCreateMutex();
}


int32_t rda_mutex_wait(void* mutex, uint32_t timeout_ms)
{

    if(mutex == NULL)
        return ERR;

    /* Mutex operations cannot be done from ISR context */
    if(rda_in_isr())
    {
        printf("rda_mutex_wait isr\n");
        return ERR;
    }

    return (xSemaphoreTake((SemaphoreHandle_t)mutex,
        rda_wait_ticks(timeout_ms)) == pdTRUE)
        ? NO_ERR
        : ERR;
}


int32_t rda_mutex_realease(void* mutex)
{

    if(mutex == NULL)
        return ERR;

    /* Mutex operations cannot be done from ISR context */
    if(rda_in_isr())
    {
        printf("rda_mutex_release isr\n");
        return ERR;
    }

    return (xSemaphoreGive((SemaphoreHandle_t)mutex) == pdTRUE)
        ? NO_ERR
        : ERR;
}


int32_t rda_mutex_delete(void* mutex)
{

    if(mutex == NULL)
        return ERR;

    /* Cannot delete RTOS objects from ISR context */
    if(rda_in_isr())
    {
        printf("rda_mutex_delete isr\n");
        return ERR;
    }

    vSemaphoreDelete((SemaphoreHandle_t)mutex);
    return NO_ERR;
}

/* Thread */
void* rda_thread_new(const uint8_t* name,
    void(*thread)(void*),
    void* arg,
    uint32_t stacksize,
    int32_t priority)
{

    TaskHandle_t task;

    if(xTaskCreate(
        (TaskFunction_t)thread,
        (const char*)name,
        stacksize / sizeof(StackType_t),
        arg,
        priority,
        &task) != pdPASS)
    {
        return NULL;
    }

    return task;
}

int32_t rda_thread_delete(void* id)
{

    vTaskDelete((TaskHandle_t)id);
    return NO_ERR;
}

void* rda_thread_get_id(void)
{

    return xTaskGetCurrentTaskHandle();
}

int32_t rda_thread_yeild(void)
{

    taskYIELD();
    return NO_ERR;
}

void rda_msleep(uint32_t ms)
{

    vTaskDelay(rda_wait_ticks(ms));
}

/* Share the kernel's nesting depth in task context. As in the original
 * RDA wrapper the MAC IRQ does not take a task critical section. */
r_void rda_critical_sec_start(r_void)
{
    if (!rda_in_isr())
        taskENTER_CRITICAL();
}

r_void rda_critical_sec_end(r_void)
{
    if (!rda_in_isr())
        taskEXIT_CRITICAL();
}

void * rda_create_interrupt(uint32_t vec, uint32_t pri, void *isr)
{
    NVIC_SetPriority((IRQn_Type)vec, (uint32_t) pri);
    NVIC_SetVector((IRQn_Type)vec, (uint32_t) isr);

    return NULL;
}

void rda_delete_interrupt(uint32_t vec)
{
    NVIC_SetVector((IRQn_Type)vec, 0);
}

void rda_enable_interrupt(uint32_t vec)
{
    NVIC_EnableIRQ((IRQn_Type)vec);
}

void rda_disable_interrupt(uint32_t vec)
{
    NVIC_DisableIRQ((IRQn_Type)vec);
}


#include "serial_api.h"
#include <stdarg.h>
extern int stdio_uart_inited;
extern serial_t stdio_uart;
static int console_enabled = 1;
void rda_console_enable(int enabled)
{
    // UART0 may have been running at a peripheral's baud and parity.
    if (enabled && !console_enabled) stdio_uart_inited = 0;
    console_enabled = enabled;
}

int __wrap_printf(const char *format, ...)
{
    if (!console_enabled) return 0;
    char buffer[192];
    va_list args;
    va_start(args, format);
    int len = vsnprintf(buffer, sizeof buffer, format, args);
    va_end(args);
    if (len > 0) {
        if (!stdio_uart_inited) {
            serial_init(&stdio_uart, STDIO_UART_TX, STDIO_UART_RX);
            serial_baud(&stdio_uart, 921600);
        }
        for (int i = 0; i < len && i < (int)sizeof buffer - 1; ++i)
            serial_putc(&stdio_uart, buffer[i]);
    }
    return len;
}

int __wrap_puts(const char *s)
{
    return __wrap_printf("%s\n", s);
}

__attribute__((used))
void *__wrap_calloc(size_t n, size_t size)
{
    if (size && n > SIZE_MAX / size)
        return NULL;
    void *ptr = pvPortMalloc(n * size);
    if (ptr)
        memset(ptr, 0, n * size);
    return ptr;
}

void* aos_malloc(unsigned int size)
{
    return pvPortMalloc(size);
}
//void aos_alloc_trace(void* addr, size_t allocator);
void aos_free(void* mem)
{
    vPortFree(mem);
}
//void* aos_realloc(void* mem, unsigned int size);
__attribute__((used))
void* __wrap_realloc(void* mem, unsigned int size)
{
    return pvPortRealloc(mem, size);
}

char* r_strcat(char* s1, const char* s2)
{
    return strcat(s1, s2);
}
__attribute__((used))
void* __wrap_malloc(unsigned int size)
{
    return pvPortMalloc(size);
}
__attribute__((used))
void __wrap_free(void* mem)
{
    vPortFree(mem);
}

/* --wrap=malloc and friends only cover the public API. Newlib also calls
 * the _r functions directly, e.g. from strtod. Keep one allocation domain
 * so that pointers can cross either API and the heap metrics include both. */
// GCC 9 nano's _reclaim_reent frees the conversion freelist and its
// container, but leaves the separately linked powers of five behind.
void rda_reclaim_reent(struct _reent *state)
{
#if defined(_REENT_SMALL) && defined(_REENT_MP_P5S)
    if (state->_mp) {
        while (_REENT_MP_P5S(state)) {
            struct _Bigint *item = _REENT_MP_P5S(state);
            _REENT_MP_P5S(state) = item->_next;
            vPortFree(item);
        }
    }
#endif
    _reclaim_reent(state);
}

static void *newlib_result(struct _reent *r, void *ptr)
{
    if (!ptr && r)
        r->_errno = ENOMEM;
    return ptr;
}

void *_malloc_r(struct _reent *r, size_t size)
{
    return newlib_result(r, pvPortMalloc(size ? size : 1));
}

void *_calloc_r(struct _reent *r, size_t n, size_t size)
{
    if (!n || !size)
        return _malloc_r(r, 1);
    return newlib_result(r, __wrap_calloc(n, size));
}

void *_realloc_r(struct _reent *r, void *ptr, size_t size)
{
    if (!ptr)
        return _malloc_r(r, size);
    if (!size) {
        vPortFree(ptr);
        return NULL;
    }
    return newlib_result(r, pvPortRealloc(ptr, size));
}

void _free_r(struct _reent *r, void *ptr)
{
    (void)r;
    vPortFree(ptr);
}
