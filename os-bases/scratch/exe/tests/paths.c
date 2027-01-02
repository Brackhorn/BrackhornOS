// What programs with windows ask for besides: paths and texts (shlwapi), streams, sums (bcrypt), threads that are there. Checks each answer itself.
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

static int wrong = 0;
#define CHECK(x) do { SetLastError(0); if (!(x)) { wrong++; printf("WRONG line %d: %s (error %lu)\n", __LINE__, #x, GetLastError()); } } while (0)
#define IS(a, b) do { if (wcscmp(a, b)) { wrong++; printf("WRONG line %d: %s is \"%ls\"\n", __LINE__, #a, (wchar_t *)(a)); } } while (0)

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
    if (wrong) { printf("%d WRONG\n", wrong); return 1; }
    printf("ALL RIGHT\n"); return 78;
}
