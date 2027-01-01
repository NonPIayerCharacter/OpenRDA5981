#include "rda_sys_wrapper.h"
#include "rda_def.h"
#include "rda59xx_daemon.h"
#include "lwip/dns.h"
#include "lwip/api.h"
#include "lwip/netifapi.h"
#include "lwip/sys.h"
#include "lwip/tcpip.h"
#include "FreeRTOS.h"
#include "semphr.h"
#include "maclib_task.h"
#include "rda59xx_lwip.h"
#include "dhcps.h"
#include "rda5981_sys_data.h"
#include "trng_api.h"

#ifdef AOS_COMP_PWRMGMT
#include "aos/pwrmgmt.h"
#endif

#define WIFISTACK_DEBUG
#ifdef WIFISTACK_DEBUG
#define WIFISTACK_PRINT(fmt, ...) do {\
            printf(fmt, ##__VA_ARGS__);\
    } while (0)
#else
#define WIFISTACK_PRINT(fmt, ...)
#endif

//debug info
//dbg level, 0 ~ close 1 ~ error 2 ~ info 3 ~ debug
//dump, 0 ~ close 1 ~ open
r_u32 rda_wland_dbg_level = 0;
r_u32 rda_wpa_dbg_level = 0;
r_u32 rda_maclib_dbg_level = 0;
r_u32 rda_wland_dump = 0;
r_u32 rda_wpa_dump = 0;
r_u32 rda_hut_dump = 0;

#define SCAN_TIMES          10
#define RECONN_TIMES        3
#define DAEMON_MAILQ_SIZE   10

#define RDA_WIFI_TASK_PRI   16

static bool rda_lwip_tcpip_init_flag = false;
static sys_sem_t rda_lwip_tcpip_inited;
r_void *daemon_queue = NULL;
r_u32 module_state = STATE_DSIABLE;
unsigned char g_airkiss_connect_flag = 0;
static rda59xx_sta_info r_sta_info;
static rda59xx_bss_info r_bss_info;
static rda59xx_ap_info r_ap_info;
static volatile bool ap_pending;
static void notify_none(WIFI_EVENT evt, void *arg) {}
static wifi_event_cb_t wifi_event_cb = notify_none;
sys_sem_t lwip_sta_netif_linked;
sys_sem_t lwip_sta_netif_has_addr;
sys_sem_t lwip_ap_netif_linked;
struct netif lwip_sta_netif;
struct netif lwip_ap_netif;

extern int sniffer_cb(void *data, unsigned short data_len);
extern unsigned int filter_backup;
static void rda59xx_lwip_tcpip_init_irq(void *eh)
{
    rda_lwip_tcpip_init_flag = true;
    sys_sem_signal(&rda_lwip_tcpip_inited);
}

r_s32 rda59xx_send_wland_msg(rda_msg *msg, r_u32 wait_time)
{
    r_s32 res;
    r_void *msg_sem = NULL;

    msg_sem = rda_sem_create(0);
    if (!msg_sem) return ERR_DEVICE;
    msg->arg3 = (r_u32)msg_sem;
    res = rda_queue_send(wland_queue, (r_u32)msg, 1000);
    if (res == R_NOERR)
        res = rda_sem_wait(msg_sem, wait_time);
    rda_sem_delete(msg_sem);

    return res;
}


static r_s32 rda59xx_send_daemon_msg(rda_msg *msg, r_u32 wait_time)
{
    r_s32 res;
    r_void *msg_sem = NULL;

    msg_sem = rda_sem_create(0);
    if (!msg_sem) return ERR_DEVICE;
    msg->arg3 = (r_u32)msg_sem;
    res = rda_queue_send(daemon_queue, (r_u32)msg, 1000);
    if (res == R_NOERR)
        res = rda_sem_wait(msg_sem, wait_time);
    rda_sem_delete(msg_sem);

    return res;
}

r_void rda59xx_get_macaddr(r_u8 *out, r_u32 mode)
{
    extern uint8_t macaddr[6];
    memcpy(out, macaddr, 6);
    if (mode == 1)
        out[0] ^= 0x04;
}

r_void rda59xx_set_macaddr(r_u8 *macaddr, r_u32 mode)
{
    rda5981_write_sys_data(macaddr, 6, RDA5981_SYS_DATA_FLAG_MAC);
    return;
}

r_u32 rda59xx_get_module_state()
{
    return module_state;
}


/* Initial DHCP and renewals use the same locked snapshot. DNS can
 * change on renewal even when lwIP does not signal a new IPv4 address. */
static bool read_sta_address(rda59xx_bss_info *info)
{
    LOCK_TCPIP_CORE();
    bool ready = netif_is_link_up(&lwip_sta_netif) &&
                 rda59xx_get_netif_ip(&lwip_sta_netif) != NULL;
    info->ipaddr = ready ? lwip_sta_netif.ip_addr.addr : 0;
    info->mask = ready ? lwip_sta_netif.netmask.addr : 0;
    info->gateway = ready ? lwip_sta_netif.gw.addr : 0;
    info->dns1 = ready ? dns_getserver(0)->addr : 0;
    info->dns2 = ready ? dns_getserver(1)->addr : 0;
    UNLOCK_TCPIP_CORE();
    return ready;
}

r_void rda59xx_sta_get_bss_info(rda59xx_bss_info *bss_info)
{
    r_memcpy(bss_info, &r_bss_info, sizeof(rda59xx_bss_info));
    if (module_state & STATE_STA)
        read_sta_address(bss_info);
}

/* Called under lwIP's core lock. Never block or call application code here. */
void rda59xx_sta_address_changed(void)
{
    if (module_state & STATE_STA) {
        rda_msg msg = { .type = DAEMON_STA_ADDRESS };
        rda_queue_send(daemon_queue, (r_u32)&msg, 0);
    }
}

static r_s32 rda59xx_sta_init(struct netif *netif)
{
    static r_u32 init_flag = 0;
    static int netif_no = 0;
    if(init_flag == 1)
        return R_NOERR;
    //rda_netif.netif_no = 0;
    if (sys_sem_new(&lwip_sta_netif_linked, 0) != ERR_OK) return ERR_DEVICE;
    if (sys_sem_new(&lwip_sta_netif_has_addr, 0) != ERR_OK) return ERR_DEVICE;

    if(rda_lwip_tcpip_init_flag == false){
        if (sys_sem_new(&rda_lwip_tcpip_inited, 0) != ERR_OK) return ERR_DEVICE;
        tcpip_init(rda59xx_lwip_tcpip_init_irq, NULL);
        sys_arch_sem_wait(&rda_lwip_tcpip_inited, 0);
        sys_sem_free(&rda_lwip_tcpip_inited);
    }

    r_memset(&lwip_sta_netif, 0, sizeof(struct netif));
    if (ERR_OK != netifapi_netif_add(&lwip_sta_netif,
#if LWIP_IPV4
                0, 0, 0,
#endif
        (void *)&netif_no, rda59xx_sta_netif_init, tcpip_input)) {
            return ERR_DEVICE;
    }
    init_flag = 1;
    return R_NOERR;
}

static r_s32 rda59xx_ap_init(struct netif *netif)
{
    static r_u32 init_flag = 0;

    if(init_flag == 1)
        return R_NOERR;
    static int netif_no = 1;
    //rda_netif.netif_no = 1;
    if (sys_sem_new(&lwip_ap_netif_linked, 0) != ERR_OK) return ERR_DEVICE;

    if(rda_lwip_tcpip_init_flag == false){
        if (sys_sem_new(&rda_lwip_tcpip_inited, 0) != ERR_OK) return ERR_DEVICE;
        tcpip_init(rda59xx_lwip_tcpip_init_irq, NULL);
        sys_arch_sem_wait(&rda_lwip_tcpip_inited, 0);
        sys_sem_free(&rda_lwip_tcpip_inited);
    }

    r_memset(&lwip_ap_netif, 0, sizeof(struct netif));
    if (ERR_OK != netifapi_netif_add(&lwip_ap_netif,
#if LWIP_IPV4
                0, 0, 0,
#endif
                (void *)&netif_no, rda59xx_ap_netif_init, tcpip_input)) {
            return ERR_DEVICE;
    }

    init_flag = 1;
    return R_NOERR;
}

static r_s32 rda59xx_sta_disconnect_internal()
{
    r_s32 res = R_NOERR;
    rda_msg msg;

    if(r_sta_info.dhcp) {
        netifapi_dhcp_release_and_stop(&lwip_sta_netif);
    }
    netifapi_netif_set_down(&lwip_sta_netif);

    msg.type = RDA59XX_WLAND_STA_DISCONNECT;
    res = rda59xx_send_wland_msg(&msg, RDA_WAIT_FOREVER);
    if(res != R_NOERR){
        WIFISTACK_PRINT("Send disconnect cmd failed!\r\n");
        return R_ERR;
    }

#if LWIP_IPV4
    ip_addr_t ipaddr;
    ip_addr_t netmask;
    ip_addr_t gw;

    IP4_ADDR(&ipaddr, 0, 0, 0, 0);
    IP4_ADDR(&netmask, 0, 0, 0, 0);
    IP4_ADDR(&gw, 0, 0, 0, 0);
    netifapi_netif_set_addr(&lwip_sta_netif, &ipaddr, &netmask, &gw);
#endif

    return res;
}

static void disconnect_station(void)
{
    if (!(module_state & STATE_STA)) return;
    module_state &= ~STATE_STA;
    r_memset(&r_bss_info, 0, sizeof(r_bss_info));
    /* Notify before waiting for WLAND so a lost link cannot leave the
     * ping watchdog armed. OpenBeken owns the reconnect timer. */
    wifi_event_cb(EVENT_STA_DISCONNECTTED, NULL);
    rda59xx_sta_disconnect_internal();
    r_memset(&r_sta_info, 0, sizeof(r_sta_info));
}

r_s32 rda59xx_request_disconnect(void)
{
    rda_msg msg = { .type = DAEMON_STA_DISCONNECT, .arg1 = DISCONNECT_ACTIVE };
    return rda_queue_send(daemon_queue, (r_u32)&msg, 0);
}

r_s32 rda59xx_sta_disconnect()
{
    rda_msg msg;
    msg.type = DAEMON_STA_DISCONNECT;
    msg.arg1 = DISCONNECT_ACTIVE;
    return rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER);
}

/* lwIP retries discovery after 2, 4 and 8 seconds. Allow the fourth
 * discover and keep one deadline even if an old notification arrives. */
#define STA_ADDR_TIMEOUT_MS 20000U

static bool wait_sta_address(void)
{
    u32_t start = sys_now();
    bool expired = false;

    for (;;) {
        if (ap_pending) return false;
        /* A status event is only a hint. Check again even on timeout. */
        bool ready = read_sta_address(&r_bss_info);
        if (ready || expired)
            return ready;

        u32_t elapsed = sys_now() - start;
        if (elapsed >= STA_ADDR_TIMEOUT_MS)
            return false;
        expired = sys_arch_sem_wait(&lwip_sta_netif_has_addr,
                                    STA_ADDR_TIMEOUT_MS - elapsed) == SYS_ARCH_TIMEOUT;
    }
}

static r_s32 rda59xx_sta_connect_internal(rda59xx_sta_info *sta_info)
{
    r_s32 res = R_NOERR, res_t = R_NOERR;
    r_u8 reconn = 0, scan_times = 0, scan_res = 0;
    r_s32 index = 0;
    rda_msg msg;
    rda59xx_scan_info r_scan_info;
    rda59xx_scan_result ap;
    r_u16 timeout_val = (g_airkiss_connect_flag) ? 10000 : 6000;

    WIFISTACK_PRINT("rda59xx_sta_connect_internal!\r\n");
    r_memcpy(&r_sta_info, sta_info, sizeof(rda59xx_sta_info));

    //scan
    r_memset(&r_scan_info, 0, sizeof(rda59xx_scan_info));
    r_memcpy(&(r_scan_info.SSID), &(r_sta_info.ssid), r_strlen(r_sta_info.ssid));
    r_scan_info.channel = r_sta_info.channel;
    r_scan_info.scan_mode = 1;
    r_scan_info.SSID_len = r_strlen(r_sta_info.ssid);
    rda59xx_del_scan_all_result();
    while (scan_times++ < SCAN_TIMES) {
        if (ap_pending) return ERR_CONNECTION;
        WIFISTACK_PRINT("scan_times=%d\r\n",scan_times);
        scan_res = rda59xx_scan_internal(&r_scan_info);
        index = rda59xx_get_scan_result_special(&ap, r_sta_info.ssid, r_sta_info.bssid, r_sta_info.channel);
        if(index != R_ERR) {
           WIFISTACK_PRINT("find the special AP\r\n");
           break;
        }
    }

    if(index == R_ERR) {
        WIFISTACK_PRINT("Can't find the special AP\r\n");
        wifi_event_cb(EVENT_STA_DISCONNECTTED, NULL);
        return R_ERR;
    }
    //connect
    while(1){
        if (ap_pending) return ERR_CONNECTION;
        /* Keep both callback handles valid across disconnects. Clear old
         * events before issuing the new command (lwIP timeout 0 is infinite). */
        xSemaphoreTake(lwip_sta_netif_linked.sem, 0);
        xSemaphoreTake(lwip_sta_netif_has_addr.sem, 0);
        msg.type = RDA59XX_WLAND_STA_CONNECT;
        msg.arg1 = (r_u32)(&r_sta_info);
        msg.arg2 = (r_u32)&ap;
        res = rda_queue_send(wland_queue, (r_u32)&msg, 2000);

        if(res != R_NOERR){
            WIFISTACK_PRINT("Send connect cmd failed!\r\n");
            wifi_event_cb(EVENT_STA_DISCONNECTTED, NULL);
            return ERR_SEND_MSG;
        }

        if (!netif_is_link_up(&lwip_sta_netif)) {
            res_t = sys_arch_sem_wait(&lwip_sta_netif_linked, timeout_val);
            if (res_t == SYS_ARCH_TIMEOUT) {
                WIFISTACK_PRINT("sta linkup SYS_ARCH_TIMEOUT!\r\n");
                res = ERR_CONNECTION;
                goto reconn;
            }

            if(!netif_is_link_up(&lwip_sta_netif)){
                WIFISTACK_PRINT("STA authentication or association failed\r\n");
                res = ERR_AUTH;
                goto reconn;
            }
        }

        netifapi_netif_set_up(&lwip_sta_netif);

        if (r_sta_info.dhcp) {
            WIFISTACK_PRINT("dhcp\r\n");
            res_t = netifapi_dhcp_start(&lwip_sta_netif);
            if (res_t) {
                WIFISTACK_PRINT("ERR_DHCP!\r\n");
                res = ERR_DHCP;
                goto reconn;
            }
        } else {
            ip4_addr_t ip = {r_sta_info.ip}, mask = {r_sta_info.netmask}, gateway = {r_sta_info.gateway};
            netifapi_netif_set_addr(&lwip_sta_netif, &ip, &mask, &gateway);
        }

        if (!wait_sta_address()) {
            WIFISTACK_PRINT("STA IPv4 address timeout (%u ms)\r\n", STA_ADDR_TIMEOUT_MS);
            res = ERR_DHCP;
            goto reconn;
        }

reconn:
        if(res == R_NOERR){
            WIFISTACK_PRINT("Connect successful!\r\n");
            rda59xx_set_data_rate(0, 0);
            // Scan results contain a WMM byte before RSSI. The BSS cache does not.
            r_memcpy(r_bss_info.bssid, ap.BSSID, sizeof(r_bss_info.bssid));
            r_memcpy(r_bss_info.ssid, ap.SSID, sizeof(r_bss_info.ssid));
            r_bss_info.ssid_len = ap.SSID_len;
            r_bss_info.channel = ap.channel;
            r_bss_info.secure = ap.secure_type;
            r_bss_info.rssi = ap.RSSI;
            WIFISTACK_PRINT("Sta got ip successful!\r\n");
            wifi_event_cb(EVENT_STA_CONNECTTED, NULL);
            wifi_event_cb(EVENT_STA_GOT_IP, NULL);
            break;
        }else{
            rda59xx_sta_disconnect_internal();
            if (ap_pending) return ERR_CONNECTION;
            if(++reconn > RECONN_TIMES){
                WIFISTACK_PRINT("reconn times=%d\r\n",reconn);
                //r_memset(&r_sta_info, 0, sizeof(rda59xx_sta_info));
                wifi_event_cb(res == ERR_AUTH ? EVENT_STA_CONNECT_FAIL : EVENT_STA_DISCONNECTTED, NULL);
                break;
            }else{
                rda_msleep(100);
                continue;
            }
        }
    }
    return res;
}

r_s32 rda59xx_sta_connect(rda59xx_sta_info *sta_info)
{
    rda_msg msg;

    WIFISTACK_PRINT("rda59xx_sta_connect!\r\n");
    msg.type = DAEMON_STA_CONNECT;
    msg.arg1 = (r_u32)sta_info;
    return rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER);
}

#ifndef DELETE_HFILOP_CODE
r_s32 rda59xx_sta_connect_ex(rda59xx_sta_info *sta_info)
{
    rda_msg msg;
    msg.type = DAEMON_STA_CONNECT;
    msg.arg1 = (r_u32)sta_info;
    rda59xx_send_daemon_msg(&msg, 1000);
    return 0;
}
#endif

r_s32 rda59xx_sta_get_ip(r_u32* ip_addr)
{
    if(module_state & STATE_STA)
        r_memcpy(ip_addr, &r_bss_info.ipaddr, sizeof(r_u32));
    return 0;
}

static r_s32 rda59xx_ap_enable_internal(rda59xx_ap_info *ap_info)
{
    rda_msg msg;
    r_s32 res = R_NOERR;

    r_memcpy(&r_ap_info, ap_info, sizeof(rda59xx_ap_info));
    res = rda59xx_ap_init(&lwip_ap_netif);
    if (res != R_NOERR) return res;
    if (netifapi_netif_set_addr(&lwip_ap_netif, (ip_addr_t *)&r_ap_info.ip,
                                (ip_addr_t *)&r_ap_info.netmask, (ip_addr_t *)&r_ap_info.gateway) != ERR_OK)
        return ERR_DEVICE;
    xSemaphoreTake(lwip_ap_netif_linked.sem, 0);

    msg.type = RDA59XX_WLAND_AP_START;
    msg.arg1 = (r_u32)&r_ap_info;
    if (rda_queue_send(wland_queue, (r_u32)&msg, 1000) != R_NOERR)
        return ERR_SEND_MSG;

    if (!netif_is_link_up(&lwip_ap_netif)) {
        sys_arch_sem_wait(&lwip_ap_netif_linked, 6000);
        if (!netif_is_link_up(&lwip_ap_netif)) {
            WIFISTACK_PRINT("AP link did not come up\r\n");
            return ERR_CONNECTION;
        }
    }
    if (netifapi_netif_set_up(&lwip_ap_netif) != ERR_OK) return ERR_DEVICE;
    LOCK_TCPIP_CORE();
    dhcps_set_addr_pool(1, (ip_addr_t *)&(r_ap_info.dhcps), (ip_addr_t *)&(r_ap_info.dhcpe));
    dhcps_init(&lwip_ap_netif);
    UNLOCK_TCPIP_CORE();

    return R_NOERR;
}

/* OpenBeken cannot wait for association or DHCP in the watchdog task.
 * A zero arg3 means completion is reported by event, not by semaphore. */
r_s32 rda59xx_request_ap(const rda59xx_ap_info *info)
{
    static rda59xx_ap_info pending;
    rda_msg msg = { .type = DAEMON_AP_ENABLE, .arg1 = (r_u32)&pending };
    taskENTER_CRITICAL();
    if (ap_pending) {
        taskEXIT_CRITICAL();
        return R_NOERR;
    }
    pending = *info;
    ap_pending = true;
    if (rda_queue_send(daemon_queue, (r_u32)&msg, 0) != R_NOERR) {
        ap_pending = false;
        taskEXIT_CRITICAL();
        return ERR_SEND_MSG;
    }
    taskEXIT_CRITICAL();
    sys_sem_signal(&lwip_sta_netif_has_addr);
    return R_NOERR;
}

r_s32 rda59xx_ap_enable(rda59xx_ap_info *ap_info)
{
    rda_msg msg;
    msg.type = DAEMON_AP_ENABLE;
    msg.arg1 = (r_u32)ap_info;
    if (rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER) != R_NOERR) return ERR_SEND_MSG;
    return (module_state & STATE_AP) ? R_NOERR : ERR_CONNECTION;
}

static r_s32 rda59xx_ap_disable_internal()
{
    rda_msg msg;
    r_s32 res = R_NOERR;

    netifapi_netif_set_down(&lwip_ap_netif);
    netifapi_netif_set_link_down(&lwip_ap_netif);
    msg.type = RDA59XX_WLAND_AP_STOP;
    rda59xx_send_wland_msg(&msg, RDA_WAIT_FOREVER);
    LOCK_TCPIP_CORE();
    dhcps_deinit();
    UNLOCK_TCPIP_CORE();

    return res;
}

r_s32 rda59xx_ap_disable()
{
    rda_msg msg;
    msg.type = DAEMON_AP_DISABLE;
    rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER);
    return 0;
}

r_s32 rda59xx_scan(rda59xx_scan_info *scan_info)
{
    r_u32 scan_num;
    rda59xx_scan_info r_scan_info;
    r_memcpy(&r_scan_info, scan_info, sizeof(rda59xx_scan_info));
    rda_msg msg;
    msg.type = DAEMON_SCAN;
    msg.arg1 = (r_u32)&r_scan_info;
    rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER);
    scan_num = rda59xx_get_scan_num();
    return scan_num;
}

r_s32 rda59xx_sniffer_enable(sniffer_handler_t handler)
{
    rda_msg msg;
    msg.type = DAEMON_SNIFFER_ENABLE;
    msg.arg1 = (r_u32)handler;
    rda59xx_send_daemon_msg(&msg, RDA_WAIT_FOREVER);
    return 0;
}

r_s32 rda59xx_sniffer_disable()
{
    rda_msg msg;
    msg.type = DAEMON_SNIFFER_DISABLE;
    rda59xx_send_daemon_msg(&msg, RDA_NO_WAIT);
    return 0;
}

/* WLAND shares a response buffer. Only the daemon sends this command,
 * never the HTTP, MQTT or timer task that requested the change. */
r_s32 rda59xx_sta_power_save(r_u8 enable)
{
    rda_msg msg = { .type = DAEMON_STA_POWER_SAVE, .arg1 = !!enable };
    return rda_queue_send(daemon_queue, (r_u32)&msg, 0);
}

static void apply_sta_power_save(int enabled)
{
    /* Same WID and modes as wland_set_sta_sleep(), with its return status
     * retained so a timeout cannot be reported as a successful change. */
    extern r_s32 wland_fil_set_cmd_data(r_u16 cmd, r_void *data, r_u16 len, r_u8 mode);
    r_u8 mode = enabled ? 2 : 0;
    if (wland_fil_set_cmd_data(0x0b, &mode, sizeof(mode), 0) == R_NOERR)
        wifi_event_cb(EVENT_STA_POWER_SAVE, &mode);
    else
        WIFISTACK_PRINT("STA power save request failed\r\n");
}

static r_void rda59xx_daemon(r_void *arg)
{
    int power_save = -1; /* Preserve the driver default until requested. */
    rda_msg msg;
    r_s32 res;

    while(1){
        r_memset(&msg, 0, sizeof(msg));
        if (0 != rda_queue_recv(daemon_queue, (r_u32)&msg, RDA_WAIT_FOREVER)) {
            WIFISTACK_PRINT("drop invalid msg\r\n");
            continue;
        }
        WIFISTACK_PRINT("daemon_q=%d,daemon_queue_msg_type=%d,module_state=0x%x\r\n",daemon_queue,msg.type,module_state);
        switch(msg.type)
        {
            case DAEMON_SNIFFER_ENABLE:
                WIFISTACK_PRINT("DAEMON_SNIFFER_ENABLE!\r\n");
                if(module_state & STATE_SNIFFER){
                    WIFISTACK_PRINT("SNIFFER has been enabled!\r\n");
                    rda_sem_release((r_void *)msg.arg3);
                    break;
                }
                res = rda59xx_sniffer_enable_internal((sniffer_handler_t)(msg.arg1));
                rda_sem_release((r_void *)msg.arg3);
                module_state |= STATE_SNIFFER;
#if (WIFI_CONFIG_SUPPORT_LOWPOWER > 0)
                pwrmgmt_wifi_powersave_enable();
#endif
                break;
            case DAEMON_SNIFFER_DISABLE:
                WIFISTACK_PRINT("DAEMON_SNIFFER_DISABLE!\r\n");
                if(!(module_state & STATE_SNIFFER)){
                    WIFISTACK_PRINT("SNIFFER has been disabled!\r\n");
                    //rda_sem_release((r_void *)msg.arg3);
                    break;
                }
                res = rda59xx_sniffer_disable_internal();
                //rda_sem_release((r_void *)msg.arg3);
                module_state &= ~(STATE_SNIFFER);
                break;
            case DAEMON_SCAN:
                WIFISTACK_PRINT("DAEMON_SCAN!\r\n");
                res = rda59xx_scan_internal((rda59xx_scan_info *)msg.arg1);
                rda_sem_release((r_void *)msg.arg3);
                break;
            case DAEMON_STA_ADDRESS:
                break; /* Refresh after dispatch, including when the queue was full. */
            case DAEMON_STA_POWER_SAVE:
                power_save = msg.arg1;
                if ((module_state & (STATE_STA | STATE_AP)) == STATE_STA)
                    apply_sta_power_save(power_save);
                break;
            case DAEMON_STA_CONNECT:
                WIFISTACK_PRINT("DAEMON_STA_CONNECT!\r\n");
                if (ap_pending || (module_state & (STATE_AP | STATE_STA))) {
                    rda_sem_release((r_void *)msg.arg3);
                    break;
                }
                res = rda59xx_sta_connect_internal((rda59xx_sta_info*)msg.arg1);
                if(res == R_NOERR)
                    module_state |= STATE_STA;
                rda_sem_release((r_void *)msg.arg3);
                if (res == R_NOERR && power_save >= 0 && !(module_state & STATE_AP))
                    apply_sta_power_save(power_save);
                break;
            case DAEMON_STA_DISCONNECT:
                WIFISTACK_PRINT("DAEMON_STA_DISCONNECT (%s)\r\n",
                                msg.arg1 == DISCONNECT_ACTIVE ? "active" : "passive");
                disconnect_station();
                if (msg.arg1 == DISCONNECT_ACTIVE && msg.arg3)
                    rda_sem_release((r_void *)msg.arg3);
                break;
            case DAEMON_AP_ENABLE:
                WIFISTACK_PRINT("DAEMON_AP_ENABLE!\r\n");
                if (!msg.arg3) disconnect_station();
                if (!(module_state & STATE_AP) &&
                    rda59xx_ap_enable_internal((rda59xx_ap_info*)msg.arg1) == R_NOERR)
                    module_state |= STATE_AP;
                if (msg.arg3) {
                    rda_sem_release((r_void *)msg.arg3);
                } else {
                    ap_pending = false;
                    wifi_event_cb((module_state & STATE_AP) ? EVENT_AP_STARTED : EVENT_AP_START_FAIL, NULL);
                }
                break;
            case DAEMON_AP_DISABLE:
                WIFISTACK_PRINT("DAEMON_AP_DISABLE!\r\n");
                if(!(module_state & STATE_AP)){
                    WIFISTACK_PRINT("AP has been stoped! shouldn't be running here!! \r\n");
                    //aos_reboot();
                    rda_sem_release((r_void *)msg.arg3);
                    break;
                }
                r_memset(&r_ap_info, 0, sizeof(rda59xx_ap_info));
                res = rda59xx_ap_disable_internal();
                module_state &= ~(STATE_AP);
                rda_sem_release((r_void *)msg.arg3);
                break;
            default:
                r_printf("unknown cmd\r\n");
                break;
        }
        if (module_state & STATE_STA) {
            bool had_ip = r_bss_info.ipaddr != 0;
            bool ready = read_sta_address(&r_bss_info);
            if (had_ip != ready)
                wifi_event_cb(ready ? EVENT_STA_GOT_IP : EVENT_STA_LOST_IP, NULL);
        }
    }
}

extern void wland_sta_init(void);
r_s32 rda59xx_wifi_init()
{
    static r_u32 init_flag = 0, thread_init_flag = 0;
    if(init_flag == 1)
        return R_NOERR;
    daemon_queue = rda_queue_create(DAEMON_MAILQ_SIZE, sizeof(rda_msg));
    WIFISTACK_PRINT("wifi_init,daemon_q=%d,dae_q is null=%d\r\n",daemon_queue,daemon_queue == NULL ? 1: 0);
    if (!daemon_queue) return ERR_DEVICE;
    module_state = STATE_INIT;
    rda59xx_set_cb_queue(daemon_queue);
    if (rda59xx_sta_init(&lwip_sta_netif) != R_NOERR) return ERR_DEVICE;
    if(thread_init_flag == 0){
        if (!rda_thread_new("maclib_thread", maclib_task, NULL, 512*8, RDA_WIFI_TASK_PRI)) return ERR_DEVICE;
        if (!rda_thread_new("wland_thread", rda59xx_wland_task, NULL, 512*8, RDA_WIFI_TASK_PRI)) return ERR_DEVICE;
        if (!rda_thread_new("daemon_thread", rda59xx_daemon, NULL, 512*5, RDA_WIFI_TASK_PRI)) return ERR_DEVICE;
        /* Allow the PHY task to detect the initial link state and set up the proper flags */
        rda_msleep(100);//wait for maclib_task running
        thread_init_flag = 1;
    }
    wland_sta_init();
    rda59xx_filter_multicast(0);
    rda59xx_set_channel(6);
    init_flag = 1;
    return R_NOERR;
}

r_s32 rda59xx_wifi_set_event_cb(wifi_event_cb_t cb)
{
    wifi_event_cb = cb ? cb : notify_none;
    return R_NOERR;
}


