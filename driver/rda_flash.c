#include "rda5981.h"
#include "rda_def.h"
#include "rda_flash.h"
#include "FreeRTOS.h"
#include "critical.h"

r_u32 flash_size = RDA_FLASH_DEFAULT_SIZE;

r_u32 rda5981_get_flash_size(void)
{
    return flash_size;
}

// Read-only command sequence used by the RDA5981 serial flasher.
// Run it from SRAM, including the bounded waits, with interrupts masked.
static inline __attribute__((always_inline)) int spi_ready(volatile r_u32 *spi)
{
    for (unsigned i = 0; i < 4096; i++)
        if (!(spi[3] & 1U)) return 1;
    return 0;
}

static __attribute__((section(".ramfunc"), noinline)) r_u32 read_jedec_id(void)
{
    volatile r_u32 *spi = (volatile r_u32 *)FLASH_CTL_REG_BASE;
    if (!spi_ready(spi)) return 0;
    r_u32 saved = spi[1], id = 0;
    spi[1] = 3U << 8;
    for (unsigned i = 0; i < 3; i++) (void)spi[4]; // drain stale RX bytes
    for (unsigned i = 0; i < 32; i++) {
        spi[0] = 0x05; // read status, wait for WIP to clear
        if (!spi_ready(spi)) break;
        if (spi[4] & 1U) continue;
        spi[0] = 0x9f;
        if (!spi_ready(spi)) break;
        for (unsigned j = 0; j < 3; j++)
            id = (id << 8) | (spi[4] & 0xffU);
        break;
    }
    spi[1] = saved;
    return id;
}

void rda5981_detect_flash_size(void)
{
    core_util_critical_section_enter();
    r_u32 id = read_jedec_id();
    r_u32 check = id ? read_jedec_id() : 0;
    core_util_critical_section_exit();

    unsigned mid = id >> 16, type = (id >> 8) & 0xff, code = id & 0xff;
    // The flasher also accepts 0x34..0x36 for the same three capacities.
    if (code >= 0x34 && code <= 0x36) code -= 0x20;
    int valid = id == check && mid && mid != 0xff && mid != 0x7f &&
        type && type != 0xff && code >= 0x14 && code <= 0x16;
    rda5981_set_flash_size(valid ? 1U << code : RDA_FLASH_DEFAULT_SIZE);
    printf("RDA5981 flash ID %06x, %u KiB%s\r\n", id, flash_size >> 10,
           valid ? "" : " (unverified, using default)");
}

// System data uses mapped addresses, OTA and the HAL use offsets. Never
// wrap an out-of-range request into the bootloader or another partition.
static int flash_offset(r_u32 *addr, r_u32 len)
{
    if (*addr >= RDA_ICACHE_BASE) *addr -= RDA_ICACHE_BASE;
    return *addr >= RDA5991H_PARTITION_TABLE_END_ADDR - RDA_ICACHE_BASE &&
           *addr < flash_size && len <= flash_size - *addr;
}

int rda5981_read_flash(r_u32 addr, char *buf, r_u32 len)
{
    int ret = 0;
    char *temp_buf = NULL, *temp_buf_aligned;

    if (!buf || !flash_offset(&addr, len)) return -1;

    if ((r_u32)buf % 4) {
        temp_buf = pvPortMalloc(len + 3);
        if (temp_buf == NULL) {
            ret = -1;
            goto out;
        }
        if ((r_u32)temp_buf % 4)
            temp_buf_aligned = temp_buf + (4-(r_u32)temp_buf%4);
        else
            temp_buf_aligned = temp_buf;

    } else {
        temp_buf_aligned = buf;
    }

    core_util_critical_section_enter();
    spi_flash_flush_cache();
    // ROM uses a word load even for a short tail. At the physical end,
    // fetch the final aligned word instead of reading beyond the device.
    if (addr + ((len + 3U) & ~3U) > flash_size) {
        r_u32 last, prefix = len & ~3U;
        if (prefix) SPI_FLASH_READ_DATA_FOR_MBED((void *)addr, temp_buf_aligned, prefix);
        SPI_FLASH_READ_DATA_FOR_MBED((void *)(flash_size - 4), &last, 4);
        r_memcpy(temp_buf_aligned + prefix, (char *)&last + ((addr + prefix) & 3U), len - prefix);
    } else {
        SPI_FLASH_READ_DATA_FOR_MBED((void *)addr, temp_buf_aligned, len);
    }
    core_util_critical_section_exit();

    if (temp_buf_aligned != buf)
        r_memcpy(buf, temp_buf_aligned, len);

out:
    if (temp_buf)
        vPortFree(temp_buf);

    return ret;
}

void rda5981_spi_flash_erase_64KB_block(r_u32 addr)
{
    if (rda_ccfg_hwver() < 4) {
        spi_wip_reset();
        spi_write_reset();
        WRITE_REG32(FLASH_CTL_TX_CMD_ADDR_REG, CMD_64KB_BLOCK_ERASE | (addr<<8));
        wait_busy_down();
        spi_wip_reset();
    } else {
        spi_wip_reset_4();
        spi_write_reset_4();
        WRITE_REG32(FLASH_CTL_TX_CMD_ADDR_REG, CMD_64KB_BLOCK_ERASE | (addr<<8));
        wait_busy_down_4();
        spi_wip_reset_4();
    }
}
void rda5981_spi_erase_partition(void *src, r_u32 counts)
{
    r_u32 a4k, a64k, a64kend, a4kend, atmp;

    if (counts > 0x00) {
        a4k  = ((r_u32)src                          ) & (~((0x01UL << 12) - 0x01UL));
        a64k = ((r_u32)src + (0x01UL << 16) - 0x01UL) & (~((0x01UL << 16) - 0x01UL));
        a64kend = ((r_u32)src + counts                          ) & (~((0x01UL << 16) - 0x01UL));
        a4kend  = ((r_u32)src + counts + (0x01UL << 12) - 0x01UL) & (~((0x01UL << 12) - 0x01UL));

        for (atmp = a4k; atmp < a4kend; atmp += (0x01UL << 12)) {
            if (a64kend > a64k) {
                if (atmp == a64k) {
                    for (; atmp < a64kend; atmp += (0x01UL << 16)) {
                        core_util_critical_section_enter();
                        rda5981_spi_flash_erase_64KB_block(atmp);
                        core_util_critical_section_exit();
                    }
                    if (atmp == a4kend)
                        break;
                }
            }
            core_util_critical_section_enter();
            rda5981_spi_flash_erase_4KB_sector(atmp);
            core_util_critical_section_exit();
        }
    }
}
//@len must be 4k aligment
int rda5981_erase_flash(r_u32 addr, r_u32 len)
{
    if (!flash_offset(&addr, len) || (addr & (SECTOR_SIZE - 1))) return -1;
    len = (len + SECTOR_SIZE - 1) & ~(SECTOR_SIZE - 1);

    core_util_critical_section_enter();
    rda5981_spi_erase_partition((void*)addr, len);
    core_util_critical_section_exit();
    return 0;
}

//@len must be 256 aligment
int rda5981_write_flash(r_u32 addr, char *buf, r_u32 len)
{
    int ret = 0;
    r_u8 *temp_buf = NULL, *temp_buf_aligned;
    r_u8 *check_buf = NULL;
    if (!buf || !flash_offset(&addr, len)) return -1;

    if ((r_u32)buf % 4) {
        temp_buf = pvPortMalloc(len + 3);
        if (temp_buf == NULL) {
            ret = -1;
            goto out;
        }
        if ((r_u32)temp_buf % 4)
            temp_buf_aligned = temp_buf + (4-(r_u32)temp_buf%4);
        else
            temp_buf_aligned = temp_buf;
        r_memcpy(temp_buf_aligned, buf, len);
    } else {
        temp_buf_aligned = (r_u8*)buf;
    }
    core_util_critical_section_enter();
    //RDA5991H_ERASE_FLASH(addr, len);
    RDA5991H_WRITE_FLASH(addr, temp_buf_aligned, len);
    core_util_critical_section_exit();

#ifdef FLASH_READ_CHECK
    if (ret == 0) {
        check_buf = pvPortMalloc(len);
        rda5981_read_flash(addr, check_buf, len);
        if (r_memcmp(buf, check_buf, len) == 0)
            ret = 0;
        else
            ret = -1;
    }
#endif /*FLASH_READ_CHECK*/

out:
    if (temp_buf)
        vPortFree(temp_buf);
    if (check_buf)
        vPortFree(check_buf);
    return ret;
}

int rda5981_set_flash_size(const r_u32 size)
{

    if (size == 0x100000 ||
        size == 0x200000 ||
        size == 0x400000) {
        flash_size = size;
        return 0;
    }

    return -1;
}


