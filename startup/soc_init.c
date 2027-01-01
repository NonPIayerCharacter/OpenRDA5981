int rda_ccfg_boot(void);
#include "soc_init.h"
#include "rda5981.h"
#include "cmsis_nvic.h"

#define UART_BASE   ((volatile uint32_t *)0x40012000U)
void uart_set_baud(uint32_t baud)
{
    uint32_t baud_divisor;
    uint32_t baud_mod;
    uint32_t ier_temp;

    baud_divisor = (AHBBusClock / baud) >> 4;
    baud_mod = (AHBBusClock / baud) & 0x0F;

    ier_temp = ((RDA_UART_TypeDef*)UART_BASE)->IER;
    ((RDA_UART_TypeDef*)UART_BASE)->LCR |= (1 << 7); //enable load devisor register
    ((RDA_UART_TypeDef*)UART_BASE)->DLL = (baud_divisor >> 0) & 0xFF;
    ((RDA_UART_TypeDef*)UART_BASE)->DLH = (baud_divisor >> 8) & 0xFF;
    ((RDA_UART_TypeDef*)UART_BASE)->LCR &= ~(1 << 7);// after loading, disable load devisor register
    ((RDA_UART_TypeDef*)UART_BASE)->IER = ier_temp;
    ((RDA_UART_TypeDef*)UART_BASE)->LCR |= (1 << 7); //enable load devisor register
    ((RDA_UART_TypeDef*)UART_BASE)->DL2 = (baud_mod >> 1) + ((baud_mod - (baud_mod >> 1)) << 4);
    ((RDA_UART_TypeDef*)UART_BASE)->LCR &= ~(1 << 7);// after loading, disable load devisor register
}

void rda_soc_init(void)
{
    rda_ccfg_boot();
    SystemCoreClockUpdate();
    uart_set_baud(921600);

    NVIC_Remap();
}
