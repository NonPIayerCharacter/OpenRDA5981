PREFIX=arm-none-eabi
CC=$(PREFIX)-gcc
CXX=$(PREFIX)-g++
AS=$(PREFIX)-as
AR=$(PREFIX)-ar
LD=$(PREFIX)-ld
OBJCOPY=$(PREFIX)-objcopy

OBK_DIR ?= ../..
APP_VERSION ?= dev
BUILD_DIR=build
BIN_DIR=bin

SRC_C = \
  cmsis/cmsis_nvic.c \
  driver/flash_api.c \
  driver/flash_common_algo.c \
  driver/gpio_api.c \
  driver/mbed_gpio.c \
  driver/mbed_pinmap_common.c \
  driver/pinmap.c \
  driver/port_api.c \
  driver/pwmout_api.c \
  driver/rda_flash.c \
  driver/serial_api.c \
  driver/spi_api.c \
  feature/sysdata/rda5981_sys_data.c \
  freertos/croutine.c \
  freertos/event_groups.c \
  freertos/list.c \
  freertos/portable/GCC/ARM_CM4F/port.c \
  middleware/heap_5.c \
  freertos/queue.c \
  freertos/stream_buffer.c \
  freertos/tasks.c \
  freertos/timers.c \
  hal/rda_ccfg_api.c \
  hal/rda_trng_api.c \
  hal/system_rda5981x.c \
  hal/trng_api.c \
  middleware/mbed_assert.c \
  middleware/mbed_board.c \
  middleware/mbed_critical.c \
  middleware/mbed_error.c \
  startup/soc_init.c \
  wifi/rda59xx_daemon.c \
  wifi/rda59xx_lwip.c \
  wifi/rda_sys_wrapper.c \
  main.c \
  lwip/src/apps/mqtt/mqtt.c \
  lwip/src/api/api_lib.c \
  lwip/src/api/api_msg.c \
  lwip/src/api/err.c \
  lwip/src/api/netbuf.c \
  lwip/src/api/netdb.c \
  lwip/src/api/netifapi.c \
  lwip/src/api/sockets.c \
  lwip/src/api/tcpip.c \
  lwip/src/core/def.c \
  lwip/src/core/dns.c \
  lwip/src/core/inet_chksum.c \
  lwip/src/core/init.c \
  lwip/src/core/ip.c \
  lwip/src/core/mem.c \
  lwip/src/core/memp.c \
  lwip/src/core/netif.c \
  lwip/src/core/pbuf.c \
  lwip/src/core/raw.c \
  lwip/src/core/stats.c \
  lwip/src/core/sys.c \
  lwip/src/core/tcp.c \
  lwip/src/core/tcp_in.c \
  lwip/src/core/tcp_out.c \
  lwip/src/core/timeouts.c \
  lwip/src/core/udp.c \
  lwip/src/core/ipv4/acd.c \
  lwip/src/core/ipv4/autoip.c \
  lwip/src/core/ipv4/dhcp.c \
  lwip/src/core/ipv4/etharp.c \
  lwip/src/core/ipv4/icmp.c \
  lwip/src/core/ipv4/igmp.c \
  lwip/src/core/ipv4/ip4.c \
  lwip/src/core/ipv4/ip4_addr.c \
  lwip/src/core/ipv4/ip4_frag.c \
  lwip/src/core/ipv6/dhcp6.c \
  lwip/src/core/ipv6/ethip6.c \
  lwip/src/core/ipv6/icmp6.c \
  lwip/src/core/ipv6/inet6.c \
  lwip/src/core/ipv6/ip6.c \
  lwip/src/core/ipv6/ip6_addr.c \
  lwip/src/core/ipv6/ip6_frag.c \
  lwip/src/core/ipv6/mld6.c \
  lwip/src/core/ipv6/nd6.c \
  lwip/src/netif/ethernet.c \
  lwip/src/netif/lowpan6.c \
  lwip/contrib/ports/freertos/sys_arch.c

SRC_CPP =
SRC_S = startup/startup_rda5981x.S
TARGET = $(BIN_DIR)/app.elf

CFLAGS = -specs=nano.specs -Os -mcpu=cortex-m4 -mthumb -mthumb-interwork \
  -mlittle-endian -mfpu=fpv4-sp-d16 -mfloat-abi=softfp \
  -fno-lto -ffunction-sections -fdata-sections -MMD -MP \
  -DTARGET_UNO_91H -DRDA5981x -DRDA5991H_HW_VER=4 \
  -DDEVICE_SERIAL=1 -DTARGET_FLASH_CMSIS_ALGO=1 -DDEVICE_FLASH=1 \
  -DDEVICE_SPI=1 -DDEVICE_STDIO_MESSAGES=1 -DDEVICE_PORTIN \
  -DDEVICE_PORTOUT -DDELETE_HFILOP_CODE \
  -I./cmsis -I./driver -I./feature/sysdata -I./include -I./middleware \
  -I./startup -I./wifi/inc -I./freertos/include \
  -I./freertos/portable/GCC/ARM_CM4F \
  -I./lwip/contrib/ports/freertos/include \
  -I./lwip/src/include

CPPFLAGS = $(CFLAGS)

LDFLAGS = -u _printf_float -Wl,--wrap=printf -Wl,--wrap=puts \
  -Wl,--wrap=calloc -Wl,--wrap=malloc -Wl,--wrap=free -Wl,--wrap=realloc \
  -Trda5981x.ld -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 \
  -mfloat-abi=softfp -specs=nano.specs -specs=nosys.specs \
  -Wl,-Map=$(BUILD_DIR)/output.map -fno-lto -nostartfiles \
  -Wl,--print-memory-usage -L./wifi/lib/TOOLCHAIN_GCC_ARM \
  -Wl,--gc-sections -lwifi_sta_ap -lm
  
include $(OBK_DIR)/platforms/RDA5981/OpenBeken.mk

# Keep all objects under this SDK, including sources from the parent checkout.
OBJ = $(patsubst %.c,$(BUILD_DIR)/%.o,$(SRC_C)) \
      $(patsubst $(OBK_DIR)/%.c,$(BUILD_DIR)/app/%.o,$(APP_SRC)) \
      $(patsubst %.S,$(BUILD_DIR)/%.o,$(SRC_S))

.PHONY: all clean
all: $(TARGET) $(BIN_DIR)/app.bin

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(@D)
	@$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/app/%.o: $(OBK_DIR)/%.c
	@mkdir -p $(@D)
	@$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.S
	@mkdir -p $(@D)
	@$(CC) $(CFLAGS) -c $< -o $@

.PHONY: FORCE
$(BUILD_DIR)/flags: FORCE
	@mkdir -p $(@D)
	@printf '%s\n' "$(CC) $(CFLAGS)" > $@.tmp
	@cmp -s $@.tmp $@ || mv -f $@.tmp $@
	@rm -f $@.tmp

$(OBJ): $(BUILD_DIR)/flags Makefile $(OBK_DIR)/platforms/RDA5981/OpenBeken.mk $(OBK_DIR)/platforms/obk_main.mk
$(TARGET): $(OBJ) rda5981x.ld wifi/lib/TOOLCHAIN_GCC_ARM/libwifi_sta_ap.a
	@mkdir -p $(@D)
	@$(CC) $(OBJ) $(LDFLAGS) -o $@

$(BIN_DIR)/app.bin: $(TARGET)
	$(OBJCOPY) -O binary -S $< $@

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)

-include $(OBJ:.o=.d)
