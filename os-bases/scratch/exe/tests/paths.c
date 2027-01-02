// What programs with windows ask for besides: paths and texts (shlwapi), streams, sums (bcrypt), threads that are there. Checks each answer itself.
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int wrong = 0;
#define CHECK(x) do { SetLastError(0); if (!(x)) { wrong++; printf("WRONG line %d: %s (error %lu)\n", __LINE__, #x, GetLastError()); } } while (0)
#define IS(a, b) do { if (wcscmp(a, b)) { wrong++; printf("WRONG line %d: %s is \"%ls\"\n", __LINE__, #a, (wchar_t *)(a)); } } while (0)

static volatile LONG rang[4];
static void CALLBACK rings(void *w, BOOLEAN timed) { InterlockedIncrement((LONG *)w); if (!timed) InterlockedIncrement(&rang[3]); }

#ifdef _WIN64
static RUNTIME_FUNCTION note;
static PRUNTIME_FUNCTION CALLBACK asked(DWORD64 pc, void *with) { (*(int *)with)++; return pc == 0x7000000010 ? &note : 0; }
#endif

int main(void) {
    WCHAR b[MAX_PATH], c[MAX_PATH];
    IS(PathFindExtensionW(L"C:\\a.b\\file.tar.gz"), L".gz"); IS(PathFindExtensionW(L"C:\\a.b\\file"), L""); IS(PathFindFileNameW(L"C:\\x\\y.txt"), L"y.txt");
    CHECK(!strcmp(PathFindFileNameA("C:\\x\\y.txt"), "y.txt") && !strcmp(PathFindExtensionA("y.txt"), ".txt"));
    wcscpy(b, L"C:\\x\\y.txt"); CHECK(PathRemoveFileSpecW(b)); IS(b, L"C:\\x"); CHECK(PathRemoveFileSpecW(b)); IS(b, L"C:\\"); CHECK(!PathRemoveFileSpecW(b));
    wcscpy(b, L"C:\\x"); CHECK(PathAppendW(b, L"..\\z\\w")); IS(b, L"C:\\z\\w"); CHECK(PathCombineW(c, L"C:\\one", L"\\two")); IS(c, L"C:\\two"); CHECK(PathCombineW(c, L"C:\\one", L"D:\\two")); IS(c, L"D:\\two");
    CHECK(PathCanonicalizeW(c, L"C:\\a\\.\\b\\..\\c")); IS(c, L"C:\\a\\c"); wcscpy(b, L"C:\\f.txt"); CHECK(PathRenameExtensionW(b, L".doc")); IS(b, L"C:\\f.doc"); PathRemoveExtensionW(b); IS(b, L"C:\\f");
    wcscpy(b, L"C:\\with space"); PathQuoteSpacesW(b); IS(b, L"\"C:\\with space\""); PathUnquoteSpacesW(b); IS(b, L"C:\\with space"); PathAddBackslashW(b); IS(b, L"C:\\with space\\"); PathRemoveBackslashW(b); IS(b, L"C:\\with space");
    CHECK(PathRelativePathToW(c, L"C:\\a\\b", FILE_ATTRIBUTE_DIRECTORY, L"C:\\a\\d\\e.txt", 0)); IS(c, L"..\\d\\e.txt");
    CHECK(PathMatchSpecW(L"photo.PNG", L"*.jpg;*.png") && !PathMatchSpecW(L"photo.gif", L"*.jpg;*.png") && PathIsRelativeW(L"x\\y") && !PathIsRelativeW(L"C:\\x") && PathIsUNCW(L"\\\\pc\\share") && PathIsRootW(L"C:\\") && !PathIsRootW(L"C:\\x") && PathGetDriveNumberW(L"C:\\x") == 2);
    IS(PathGetArgsW(L"\"C:\\a b.exe\" one two"), L"one two");
    IS(StrStrIW(L"Hello There", L"THERE"), L"There"); CHECK(!StrStrW(L"Hello", L"hello")); IS(StrChrW(L"a=b", L'='), L"=b"); CHECK(StrCmpLogicalW(L"file10", L"file9") > 0 && StrCmpLogicalW(L"File2", L"file2") == 0 && StrCmpNIW(L"ABCx", L"abcy", 3) == 0);
    int n = 0; CHECK(StrToIntW(L"  -42x") == -42 && StrToIntExW(L"0x1F", STIF_SUPPORT_HEX, &n) && n == 31); wcscpy(b, L"--a-b--"); CHECK(StrTrimW(b, L"-")); IS(b, L"a-b");
    WCHAR *d = StrDupW(L"again"); CHECK(d); IS(d, L"again"); CHECK(!LocalFree(d)); CHECK(SHStrDupW(L"task", &d) == S_OK); IS(d, L"task"); CoTaskMemFree(d);
    DWORD k = MAX_PATH; CHECK(UrlCreateFromPathW(L"C:\\a b\\c.txt", b, &k, 0) == S_OK); IS(b, L"file:///C:/a%20b/c.txt"); k = MAX_PATH; CHECK(PathCreateFromUrlW(b, c, &k, 0) == S_OK); IS(c, L"C:\\a b\\c.txt");
    printf("paths and texts\n");

    IStream *s = 0; CHECK(CreateStreamOnHGlobal(0, TRUE, &s) == S_OK && s);
    if (s) {
        char t[16] = {0}; ULONG did = 0; LARGE_INTEGER z = {0}; ULARGE_INTEGER at; STATSTG st = {0}; HGLOBAL g = 0;
        CHECK(IStream_Write(s, "hello stream", 12, &did) == S_OK && did == 12); CHECK(IStream_Seek(s, z, STREAM_SEEK_CUR, &at) == S_OK && at.QuadPart == 12);
        z.QuadPart = -6; CHECK(IStream_Seek(s, z, STREAM_SEEK_END, &at) == S_OK && at.QuadPart == 6); CHECK(IStream_Read(s, t, 15, &did) >= 0 && did == 6 && !strcmp(t, "stream"));
        CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 12 && st.type == STGTY_STREAM); CHECK(GetHGlobalFromStream(s, &g) == S_OK && g && GlobalSize(g) >= 12 && !memcmp(GlobalLock(g), "hello", 5));
        IUnknown *u = 0; CHECK(IStream_QueryInterface(s, &IID_IUnknown, (void **)&u) == S_OK && u); if (u) IUnknown_Release(u); CHECK(IStream_Release(s) == 0);
    }
    CHECK(SHCreateStreamOnFileEx(L"streamed.txt", STGM_CREATE | STGM_WRITE, FILE_ATTRIBUTE_NORMAL, TRUE, 0, &s) == S_OK && s); if (s) { CHECK(IStream_Write(s, "abc", 3, 0) == S_OK); IStream_Release(s); }
    FILE *f = fopen("streamed.txt", "rb"); char t[8] = {0}; CHECK(f && fread(t, 1, 7, f) == 3 && !strcmp(t, "abc")); if (f) fclose(f); DeleteFileW(L"streamed.txt");
    printf("streams\n");

    BCRYPT_ALG_HANDLE a = 0; BCRYPT_HASH_HANDLE h = 0; UCHAR o[32]; DWORD len = 0, got = 0;
    CHECK(BCryptOpenAlgorithmProvider(&a, L"SHA256", 0, 0) == 0 && BCryptGetProperty(a, L"HashDigestLength", (PUCHAR)&len, 4, &got, 0) == 0 && len == 32);
    CHECK(BCryptCreateHash(a, &h, 0, 0, 0, 0, 0) == 0 && BCryptHashData(h, (PUCHAR)"abc", 3, 0) == 0 && BCryptFinishHash(h, o, 32, 0) == 0 && o[0] == 0xba && o[31] == 0xad && BCryptDestroyHash(h) == 0 && BCryptCloseAlgorithmProvider(a, 0) == 0);
    HANDLE p = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 e = {sizeof e}; int me = 0; CHECK(p != INVALID_HANDLE_VALUE);
    for (BOOL more = Thread32First(p, &e); more; more = Thread32Next(p, &e)) if (e.th32ThreadID == GetCurrentThreadId() && e.th32OwnerProcessID == GetCurrentProcessId()) me++;
    CHECK(me == 1); CloseHandle(p);
    LPITEMIDLIST i = ILCreateFromPathW(L"C:\\"), j = i ? ILClone(i) : 0; CHECK(i && j && ILIsEqual(i, j) && SHGetPathFromIDListW(j, b)); IS(b, L"C:\\"); ILFree(i); ILFree(j);
    printf("sums, threads, places\n");
#ifdef _WIN64
    // (Mono and .NET, whose code is made while they run)
    DWORD64 base = 0; int times = 0; CHECK(RtlInstallFunctionTableCallback(0x7000000003, 0x7000000000, 0x1000, asked, &times, 0)); CHECK(!RtlInstallFunctionTableCallback(0x7000000000, 0x7000000000, 0x1000, asked, &times, 0));
    CHECK(RtlLookupFunctionEntry(0x7000000010, &base, 0) == &note && base == 0x7000000000 && times == 1); CHECK(!RtlLookupFunctionEntry(0x7000000020, &base, 0) && times == 2); CHECK(!RtlLookupFunctionEntry(0x7000001000, &base, 0) && times == 2);
    CHECK(RtlDeleteFunctionTable((PRUNTIME_FUNCTION)0x7000000003) && !RtlLookupFunctionEntry(0x7000000010, &base, 0) && times == 2);
#endif

    HANDLE q = CreateTimerQueue(), t1 = 0, t2 = 0, w1 = 0, w2 = 0, ev = CreateEventW(0, FALSE, FALSE, 0), end = CreateEventW(0, TRUE, FALSE, 0);
    CHECK(CreateTimerQueueTimer(&t1, q, rings, (void *)&rang[0], 20, 0, 0) && CreateTimerQueueTimer(&t2, q, rings, (void *)&rang[1], 10, 20, 0)); Sleep(300); CHECK(rang[0] == 1 && rang[1] > 4);
    CHECK(ChangeTimerQueueTimer(q, t2, 100000, 0)); Sleep(50); LONG had = rang[1]; Sleep(80); CHECK(rang[1] == had); CHECK(DeleteTimerQueueTimer(q, t1, INVALID_HANDLE_VALUE)); CHECK(DeleteTimerQueueEx(q, end) && WaitForSingleObject(end, 2000) == 0); CHECK(!DeleteTimerQueueTimer(q, t2, 0));
    CHECK(RegisterWaitForSingleObject(&w1, ev, rings, (void *)&rang[2], INFINITE, WT_EXECUTEDEFAULT)); SetEvent(ev); Sleep(100); SetEvent(ev); Sleep(100); CHECK(rang[2] == 2 && rang[3] == 2); CHECK(UnregisterWaitEx(w1, INVALID_HANDLE_VALUE)); SetEvent(ev); Sleep(100); CHECK(rang[2] == 2); ResetEvent(ev);
    CHECK(RegisterWaitForSingleObject(&w2, ev, rings, (void *)&rang[2], 30, WT_EXECUTEONLYONCE)); Sleep(200); CHECK(rang[2] == 3 && rang[3] == 2); CHECK(UnregisterWait(w2));
    HKEY key; CHECK(!RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\Told", &key)); ResetEvent(end); CHECK(!RegNotifyChangeKeyValue(key, TRUE, REG_NOTIFY_CHANGE_LAST_SET, end, TRUE)); CHECK(WaitForSingleObject(end, 300) == WAIT_TIMEOUT); RegSetValueExW(key, L"a", 0, REG_SZ, (BYTE *)L"b", 4); CHECK(WaitForSingleObject(end, 3000) == 0); RegCloseKey(key);
    CHECK(!SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Told") && RegOpenKeyW(HKEY_CURRENT_USER, L"Software\\Told", &key));
    printf("told later\n");

    ULONG room = 0; CHECK(GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, 0, 0, &room) == ERROR_BUFFER_OVERFLOW && room); IP_ADAPTER_ADDRESSES *all = malloc(room); int own = 0;
    CHECK(!GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, 0, all, &room));
    for (IP_ADAPTER_ADDRESSES *x = all; x; x = x->Next) { CHECK(x->Length == sizeof *x && x->AdapterName[0] == '{' && x->FriendlyName[0] && x->Mtu); if (x->IfType == IF_TYPE_SOFTWARE_LOOPBACK) { struct sockaddr_in *sa = (void *)x->FirstUnicastAddress->Address.lpSockaddr; own = sa->sin_family == AF_INET && sa->sin_addr.S_un.S_un_b.s_b1 == 127 && x->OperStatus == IfOperStatusUp && x->FirstUnicastAddress->OnLinkPrefixLength == 8; } }
    CHECK(own); free(all);
    UUID id; RPC_WSTR said = 0; RPC_STATUS st2; CHECK(!UuidFromStringW((RPC_WSTR)L"00112233-4455-6677-8899-aabbccddeeff", &id) && id.Data1 == 0x112233 && id.Data4[7] == 0xff && !UuidToStringW(&id, &said)); if (said) { IS((WCHAR *)said, L"00112233-4455-6677-8899-aabbccddeeff"); RpcStringFreeW(&said); } CHECK(!said && !UuidIsNil(&id, &st2) && UuidCompare(&id, &id, &st2) == 0);
    printf("network cards, ids\n");
    if (wrong) { printf("%d WRONG\n", wrong); return 1; }
    printf("ALL RIGHT\n"); return 78;
}
