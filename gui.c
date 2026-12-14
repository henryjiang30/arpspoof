/* ============================================================
   gui.c - Win32 front end for arpspoof (lab networks only).
   Unicode build; reuses the CLI core by including arpspoof.c.
   ============================================================ */
#define UNICODE
#define _UNICODE
#define ARPSPOOF_AS_LIB
#include "arpspoof.c"

#include <commctrl.h>

#define IDC_COMBO_IFACE   101
#define IDC_BTN_REFRESH   102
#define IDC_BTN_SCAN      103
#define IDC_LIST_HOSTS    104
#define IDC_EDIT_TARGET   105
#define IDC_EDIT_GATEWAY  106
#define IDC_EDIT_INTERVAL 107
#define IDC_EDIT_DURATION 108
#define IDC_CHK_PCAP      109
#define IDC_EDIT_PCAP     110
#define IDC_BTN_START     111
#define IDC_BTN_STOP      112
#define IDC_EDIT_LOG      113
#define IDC_STATUS        114
#define IDC_LBL_IFACE     115
#define IDC_LBL_TARGET    116
#define IDC_LBL_GATEWAY   117
#define IDC_LBL_IVAL      118
#define IDC_LBL_DUR       119
#define IDC_LBL_HOSTS     120

#define WM_APP_LOG       (WM_APP + 1)
#define WM_APP_DONE      (WM_APP + 2)
#define WM_APP_SCAN_DONE (WM_APP + 3)

static HWND g_hwnd, g_combo, g_list, g_target, g_gateway, g_ival, g_dur;
static HWND g_chk, g_pcap, g_btnStart, g_btnStop, g_log, g_status, g_lblHosts;
static HFONT g_font;
static ADAPTER g_ads[32];
static int g_nads = 0;
static int g_scale = 100;
static HANDLE g_thread = NULL;
static volatile int g_busy = 0;

static int S(int v) { return MulDiv(v, g_scale, 100); }

static void w2a(const wchar_t *w, char *out, int n)
{
    if (!w || !*w) { if (n > 0) out[0] = 0; return; }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out, n, NULL, NULL);
}

static void post_log(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    char *dup = _strdup(buf);
    if (!dup) return;
    PostMessageW(g_hwnd, WM_APP_LOG, 0, (LPARAM)dup);
}

static void gui_log_cb(void *user, const char *msg)
{
    (void)user;
    post_log("%s", msg);
}

/* ---------- adapter list ---------- */
static void fill_adapters(void)
{
    g_nads = list_adapters(g_ads, 32);
    SendMessageW(g_combo, CB_RESETCONTENT, 0, 0);
    int pick = 0;
    for (int i = 0; i < g_nads; i++) {
        char ip[32], line[400];
        wchar_t wline[400];
        ip_str(g_ads[i].ip, ip, sizeof(ip));
        snprintf(line, sizeof(line), "#%d  %s  (%s/%d)", i + 1, g_ads[i].description, ip, g_ads[i].prefix);
        MultiByteToWideChar(CP_UTF8, 0, line, -1, wline, 400);
        SendMessageW(g_combo, CB_ADDSTRING, 0, (LPARAM)wline);
        if (g_ads[i].gateway && pick == 0) pick = i;
    }
    SendMessageW(g_combo, CB_SETCURSEL, pick, 0);
    if (g_nads > 0 && g_ads[pick].gateway) {
        char gw[32];
        wchar_t wgw[32];
        ip_str(g_ads[pick].gateway, gw, sizeof(gw));
        MultiByteToWideChar(CP_UTF8, 0, gw, -1, wgw, 32);
        SetWindowTextW(g_gateway, wgw);
    }
}

/* ---------- host list ---------- */
static void fill_hosts(void)
{
    SendMessageW(g_list, LVM_DELETEALLITEMS, 0, 0);
    int sel = (int)SendMessageW(g_combo, CB_GETCURSEL, 0, 0);
    for (int i = 0; i < g_nhosts; i++) {
        char ip[32], mac[32], note[160] = "";
        wchar_t wip[40], wmac[40], wnote[200];
        ip_str(g_hosts[i].ip, ip, sizeof(ip));
        mac_str(g_hosts[i].mac, mac, sizeof(mac));
        const char *v = mac_vendor(g_hosts[i].mac);
        if (sel >= 0 && g_hosts[i].ip == g_ads[sel].ip) strcat(note, "this host");
        if (sel >= 0 && g_ads[sel].gateway && g_hosts[i].ip == g_ads[sel].gateway) {
            if (*note) strcat(note, ", ");
            strcat(note, "gateway");
        }
        if (*v) {
            if (*note) strcat(note, ", ");
            strcat(note, v);
        } else if (g_hosts[i].mac[0] & 0x02) {
            if (*note) strcat(note, ", ");
            strcat(note, "locally-administered");
        }
        MultiByteToWideChar(CP_UTF8, 0, ip, -1, wip, 40);
        MultiByteToWideChar(CP_UTF8, 0, mac, -1, wmac, 40);
        MultiByteToWideChar(CP_UTF8, 0, note, -1, wnote, 200);

        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = i;
        it.pszText = wip;
        it.lParam = (LPARAM)g_hosts[i].ip;
        int idx = (int)SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        LVITEMW sub;
        memset(&sub, 0, sizeof(sub));
        sub.iItem = idx;
        sub.mask = LVIF_TEXT;
        sub.pszText = wmac;
        sub.iSubItem = 1;
        SendMessageW(g_list, LVM_SETITEMW, 0, (LPARAM)&sub);
        sub.pszText = wnote;
        sub.iSubItem = 2;
        SendMessageW(g_list, LVM_SETITEMW, 0, (LPARAM)&sub);
    }
    wchar_t b[64];
    swprintf(b, 64, L"Hosts found: %d", g_nhosts);
    SetWindowTextW(g_lblHosts, b);
}

/* ---------- worker ---------- */
typedef struct {
    int mode;              /* 0 = scan, 1 = mitm */
    int adapter;
    char target[64];
    char gateway[64];
    double interval;
    double duration;
    char pcap[520];
} JOB;

static DWORD WINAPI worker_proc(LPVOID arg)
{
    JOB *j = (JOB *)arg;
    ADAPTER *A = &g_ads[j->adapter];
    g_stop = 0;

    if (j->mode == 0) {
        char err[256] = {0};
        int n = 0;
        post_log("scanning subnet on #%d %s ...", j->adapter + 1, A->description);
        if (ap_scan(A, &n, err, sizeof(err))) post_log("scan failed: %s", err);
        else post_log("scan finished: %d host(s)", n);
        PostMessageW(g_hwnd, WM_APP_SCAN_DONE, 0, 0);
        free(j);
        return 0;
    }

    unsigned long tip = 0, gip = 0;
    if (!parse_ip(j->target, &tip)) { post_log("bad target IP: %s", j->target); goto finish; }
    if (j->gateway[0]) { if (!parse_ip(j->gateway, &gip)) { post_log("bad gateway IP: %s", j->gateway); goto finish; } }
    else gip = A->gateway;
    if (!gip) { post_log("no gateway; fill the Gateway field"); goto finish; }

    unsigned char tg[6] = {0}, gw[6] = {0};
    if (ap_resolve_mac(gip, A->ip, gw)) { post_log("cannot resolve gateway MAC"); goto finish; }
    if (ap_resolve_mac(tip, A->ip, tg)) { post_log("cannot resolve target MAC (host offline?)"); goto finish; }

    MITM m;
    memset(&m, 0, sizeof(m));
    m.A = A;
    m.target_ip = tip;
    m.gateway_ip = gip;
    memcpy(m.tg_mac, tg, 6);
    memcpy(m.gw_mac, gw, 6);
    m.interval = j->interval;
    m.duration = j->duration;
    m.out_path = j->pcap;
    m.stop = &g_stop;
    m.log = gui_log_cb;

    post_log("poisoning %s <-> %s via this host", j->target, j->gateway);
    if (j->pcap[0]) post_log("saving forwarded frames to %s", j->pcap);
    ap_run_mitm(&m);
    PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)m.poisoned, (LPARAM)m.forwarded);

finish:
    free(j);
    return 0;
}

static void get_text_a(HWND h, char *out, int n)
{
    wchar_t w[600];
    GetWindowTextW(h, w, 600);
    w2a(w, out, n);
}

static void start_job(int mode)
{
    if (g_busy) return;
    if (g_nads == 0) { post_log("no adapter"); return; }
    int sel = (int)SendMessageW(g_combo, CB_GETCURSEL, 0, 0);
    if (sel < 0) sel = 0;

    JOB *j = (JOB *)calloc(1, sizeof(JOB));
    if (!j) return;
    j->mode = mode;
    j->adapter = sel;
    get_text_a(g_target, j->target, sizeof(j->target));
    get_text_a(g_gateway, j->gateway, sizeof(j->gateway));
    char tmp[64];
    get_text_a(g_ival, tmp, sizeof(tmp));
    j->interval = atof(tmp);
    if (j->interval <= 0) j->interval = 1.5;
    get_text_a(g_dur, tmp, sizeof(tmp));
    j->duration = atof(tmp);
    if (mode == 1 && SendMessageW(g_chk, BM_GETCHECK, 0, 0) == BST_CHECKED)
        get_text_a(g_pcap, j->pcap, sizeof(j->pcap));

    if (g_thread) { CloseHandle(g_thread); g_thread = NULL; }
    g_busy = 1;
    EnableWindow(g_btnStart, FALSE);
    EnableWindow(g_btnStop, mode == 1);
    g_thread = CreateThread(NULL, 0, worker_proc, j, 0, NULL);
}

static BOOL CALLBACK font_proc(HWND h, LPARAM lp)
{
    (void)lp;
    SendMessageW(h, WM_SETFONT, (WPARAM)g_font, TRUE);
    return TRUE;
}

static HWND mk(const wchar_t *cls, const wchar_t *text, DWORD style, DWORD exstyle,
               int x, int y, int w, int h, HWND parent, int id)
{
    return CreateWindowExW(exstyle, cls, text, style | WS_CHILD | WS_VISIBLE,
                           S(x), S(y), S(w), S(h), parent, (HMENU)(INT_PTR)id, NULL, NULL);
}

/* ---------- window ---------- */
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        mk(L"STATIC", L"Adapter:", 0, 0, 12, 16, 64, 18, hwnd, IDC_LBL_IFACE);
        g_combo = mk(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 0, 80, 12, 430, 220, hwnd, IDC_COMBO_IFACE);
        mk(L"BUTTON", L"Refresh", BS_PUSHBUTTON, 0, 520, 12, 80, 24, hwnd, IDC_BTN_REFRESH);
        mk(L"BUTTON", L"Scan subnet", BS_PUSHBUTTON, 0, 610, 12, 110, 24, hwnd, IDC_BTN_SCAN);
        g_lblHosts = mk(L"STATIC", L"Hosts found: 0", 0, 0, 730, 16, 140, 18, hwnd, IDC_LBL_HOSTS);

        g_list = mk(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, WS_EX_CLIENTEDGE,
                    12, 44, 856, 186, hwnd, IDC_LIST_HOSTS);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        LVCOLUMNW col;
        memset(&col, 0, sizeof(col));
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = S(140); col.pszText = L"IP";   ListView_InsertColumn(g_list, 0, &col);
        col.cx = S(170); col.pszText = L"MAC";  ListView_InsertColumn(g_list, 1, &col);
        col.cx = S(380); col.pszText = L"Note"; ListView_InsertColumn(g_list, 2, &col);

        int y = 246;
        mk(L"STATIC", L"Target IP:", 0, 0, 12, y + 4, 66, 18, hwnd, IDC_LBL_TARGET);
        g_target = mk(L"EDIT", L"", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 82, y, 130, 24, hwnd, IDC_EDIT_TARGET);
        mk(L"STATIC", L"Gateway:", 0, 0, 226, y + 4, 60, 18, hwnd, IDC_LBL_GATEWAY);
        g_gateway = mk(L"EDIT", L"", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 292, y, 130, 24, hwnd, IDC_EDIT_GATEWAY);
        mk(L"STATIC", L"Interval (s):", 0, 0, 436, y + 4, 74, 18, hwnd, IDC_LBL_IVAL);
        g_ival = mk(L"EDIT", L"1.5", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 516, y, 60, 24, hwnd, IDC_EDIT_INTERVAL);
        mk(L"STATIC", L"Duration (s, 0=until Stop):", 0, 0, 590, y + 4, 160, 18, hwnd, IDC_LBL_DUR);
        g_dur = mk(L"EDIT", L"0", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 760, y, 60, 24, hwnd, IDC_EDIT_DURATION);

        y = 282;
        g_chk = mk(L"BUTTON", L"Save forwarded frames to pcap", BS_AUTOCHECKBOX, 0, 12, y, 220, 20, hwnd, IDC_CHK_PCAP);
        g_pcap = mk(L"EDIT", L"", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 240, y - 2, 628, 24, hwnd, IDC_EDIT_PCAP);

        y = 316;
        g_btnStart = mk(L"BUTTON", L"Start", BS_DEFPUSHBUTTON, 0, 12, y, 96, 30, hwnd, IDC_BTN_START);
        g_btnStop = mk(L"BUTTON", L"Stop", BS_PUSHBUTTON, 0, 116, y, 96, 30, hwnd, IDC_BTN_STOP);
        EnableWindow(g_btnStop, FALSE);
        g_status = mk(L"STATIC", L"Idle", 0, 0, 228, y + 8, 640, 18, hwnd, IDC_STATUS);

        g_log = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE,
                   12, 356, 856, 238, hwnd, IDC_EDIT_LOG);
        SendMessageW(g_log, EM_SETLIMITTEXT, 0, 0);

        HDC dc = GetDC(hwnd);
        int dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(hwnd, dc);
        g_font = CreateFontW(-MulDiv(9, dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        EnumChildWindows(hwnd, font_proc, 0);

        fill_adapters();
        {
            char exe[512], p[600];
            wchar_t wp[600];
            ap_exe_dir(exe, sizeof(exe));
            snprintf(p, sizeof(p), "%s\\arpspoof_capture.pcap", exe);
            MultiByteToWideChar(CP_UTF8, 0, p, -1, wp, 600);
            SetWindowTextW(g_pcap, wp);
        }
        post_log("Ready. 1) pick adapter 2) Scan subnet 3) click a host 4) Start");
        post_log("Only use on your own lab network. Stop restores both ARP entries.");
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wParam), code = HIWORD(wParam);
        if (id == IDC_BTN_REFRESH && code == BN_CLICKED) {
            fill_adapters();
            post_log("adapters refreshed");
        } else if (id == IDC_BTN_SCAN && code == BN_CLICKED) {
            start_job(0);
        } else if (id == IDC_BTN_START && code == BN_CLICKED) {
            start_job(1);
        } else if (id == IDC_BTN_STOP && code == BN_CLICKED) {
            g_stop = 1;
            SetWindowTextW(g_status, L"Stopping...");
            post_log("stop requested");
        } else if (id == IDC_COMBO_IFACE && code == CBN_SELCHANGE) {
            int sel = (int)SendMessageW(g_combo, CB_GETCURSEL, 0, 0);
            if (sel >= 0 && g_ads[sel].gateway) {
                char gw[32];
                wchar_t wgw[32];
                ip_str(g_ads[sel].gateway, gw, sizeof(gw));
                MultiByteToWideChar(CP_UTF8, 0, gw, -1, wgw, 32);
                SetWindowTextW(g_gateway, wgw);
            }
        }
        return 0;
    }
    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)lParam;
        if (nh->idFrom == IDC_LIST_HOSTS) {
            if (nh->code == LVN_ITEMCHANGED) {
                NMLISTVIEW *n = (NMLISTVIEW *)lParam;
                if ((n->uChanged & LVIF_STATE) && (n->uNewState & LVIS_SELECTED)) {
                    unsigned long ip = (unsigned long)n->lParam;
                    if (ip) {
                        char s[32];
                        wchar_t ws[32];
                        ip_str(ip, s, sizeof(s));
                        MultiByteToWideChar(CP_UTF8, 0, s, -1, ws, 32);
                        SetWindowTextW(g_target, ws);
                    }
                }
            } else if (nh->code == NM_DBLCLK) {
                start_job(1);
            }
        }
        return 0;
    }
    case WM_APP_LOG: {
        char *s = (char *)lParam;
        wchar_t w[1200];
        MultiByteToWideChar(CP_UTF8, 0, s, -1, w, 1200);
        int len = GetWindowTextLengthW(g_log);
        SendMessageW(g_log, EM_SETSEL, len, len);
        SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)w);
        SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)L"\r\n");
        SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
        free(s);
        return 0;
    }
    case WM_APP_SCAN_DONE:
        fill_hosts();
        g_busy = 0;
        EnableWindow(g_btnStart, TRUE);
        SetWindowTextW(g_status, L"Idle");
        return 0;
    case WM_APP_DONE: {
        g_busy = 0;
        EnableWindow(g_btnStart, TRUE);
        EnableWindow(g_btnStop, FALSE);
        wchar_t b[128];
        swprintf(b, 128, L"Stopped: poison %lu, forwarded %lu", (unsigned long)wParam, (unsigned long)lParam);
        SetWindowTextW(g_status, b);
        return 0;
    }
    case WM_CLOSE:
        if (g_busy) {
            g_stop = 1;
            if (g_thread) WaitForSingleObject(g_thread, 4000);
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmd, int show)
{
    (void)hPrev; (void)cmd; (void)show;
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    HDC dc = GetDC(NULL);
    g_scale = GetDeviceCaps(dc, LOGPIXELSY) * 100 / 96;
    ReleaseDC(NULL, dc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"ARPSpoofGUI";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassW(&wc);

    RECT r = { 0, 0, S(880), S(606) };
    AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);
    g_hwnd = CreateWindowExW(0, L"ARPSpoofGUI", L"ARPSpoof - ARP spoof / scanner (lab only)",
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                             r.right - r.left, r.bottom - r.top, NULL, NULL, hInst, NULL);
    if (!g_hwnd) return 1;
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
