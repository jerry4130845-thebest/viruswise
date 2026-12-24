// VirusWise Defense Lab | Windows x64 | no elevated rights required.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <cstdio>
#include <string>
#include <vector>
#include <stdexcept>
#include <utility>
#include <io.h>
#include <fcntl.h>

using std::wstring;
namespace {
struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE value) : h(value) {}
    Handle(Handle&& other) noexcept : h(std::exchange(other.h, INVALID_HANDLE_VALUE)) {}
    Handle(const Handle&) = delete;
    ~Handle() { if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h); }
};

wstring nonce() {
    GUID id{}; wchar_t text[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, text, 40)) throw std::runtime_error("GUID");
    return text;
}

wstring tempRoot() {
    wchar_t path[MAX_PATH + 1]{};
    DWORD n = GetTempPathW(MAX_PATH, path);
    if (n < 3 || n >= MAX_PATH || path[1] != L':') throw std::runtime_error("TEMP path");
    const UINT type = GetDriveTypeW(wstring(path, 3).c_str());
    if (type != DRIVE_FIXED && type != DRIVE_RAMDISK && type != DRIVE_REMOVABLE)
        throw std::runtime_error("local TEMP");
    return wstring(path) + L"VWLab-" + nonce();
}

struct Log {
    wstring path = tempRoot() + L".log";
    Handle file{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    Log() {
        if (file.h == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            wprintf(L"无法创建日志（Windows %lu）：%ls。仅输出到控制台。\n",error,path.c_str());
            return;
        }
        wprintf(L"日志（UTF-8）：%ls\n", path.c_str());
    }
    void line(const wstring& text) {
        SYSTEMTIME t{}; GetLocalTime(&t); wchar_t stamp[48]{};
        swprintf_s(stamp, L"%04u-%02u-%02u %02u:%02u:%02u.%03u  ", t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);
        wstring row = stamp + text + L"\r\n";
        wprintf(L"%ls",row.c_str());
        if (file.h == INVALID_HANDLE_VALUE) return;
        int length = WideCharToMultiByte(CP_UTF8,0,row.c_str(),-1,nullptr,0,nullptr,nullptr);
        if (length <= 1) throw std::runtime_error("encoding");
        std::string utf8(length, 0); DWORD written = 0;
        if (!WideCharToMultiByte(CP_UTF8,0,row.c_str(),-1,utf8.data(),length,nullptr,nullptr) ||
            !WriteFile(file.h,utf8.data(),length-1,&written,nullptr) || written != DWORD(length-1) ||
            !FlushFileBuffers(file.h)) throw std::runtime_error("log write");
    }
};

// Pure state machine. No process or SCM handles, no service installation.
enum class Phase { healthy, offline, missing, starting, recovered };
struct StandIn {
    Phase phase = Phase::healthy;
    unsigned generation = 1;
    bool desktop = true;
    void closeWindow() { desktop = false; }
    void fail() { if (phase == Phase::healthy) phase = Phase::offline; }
    void remove() { phase = Phase::missing; }
    void relaunch() { if (phase == Phase::offline) { ++generation; phase = Phase::starting; } }
    bool ready(unsigned instance) {
        if (phase != Phase::starting || instance != generation) return false;
        phase = Phase::recovered; return true;
    }
};

void drill(Log& log, bool recovery) {
    StandIn mock; mock.closeWindow();
    log.line(L"[模拟] 桌面替身已退出，后台替身仍运行；未接触真实程序。");
    mock.fail();
    log.line(L"[模拟] 后台替身异常退出，防护就绪已失效。");
    if (!recovery) {
        mock.remove(); mock.relaunch();
        if (mock.phase != Phase::missing || mock.ready(1)) throw std::runtime_error("missing");
        log.line(L"[模拟] 服务记录已清除，未恢复。测试结论：注册缺失，崩溃恢复无法重建服务。");
        return;
    }
    mock.relaunch();
    log.line(L"[模拟] 新实例已启动，未就绪；拒绝旧实例心跳。");
    if (mock.ready(1) || !mock.ready(2) || mock.ready(2)) throw std::runtime_error("generation");
    log.line(L"[模拟] 🍾 开香槟！替身的新实例已就绪。此结果不是实机防护成绩。");
}

bool confirm(const wchar_t* prompt) {
    wprintf(L"%ls [y/N] ", prompt); fflush(stdout);
    wchar_t input[32]{};
    return fgetws(input,32,stdin) && (wstring(input)==L"y\n" || wstring(input)==L"Y\n");
}

// Never reopen a filename for modification/deletion. Only fresh handles are used.
void fileTrial(Log& log, bool batch, bool erase) {
    const unsigned count = batch ? 24 : 1;
    PWSTR profile = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_Profile,0,nullptr,&profile))) throw std::runtime_error("profile");
    wstring dir(profile); CoTaskMemFree(profile);
    if (dir.size()<3 || dir[1]!=L':' || GetDriveTypeW(dir.substr(0,3).c_str())!=DRIVE_FIXED) throw std::runtime_error("local profile");
    dir += L"\\VWLab-" + nonce();
    if (!CreateDirectoryW(dir.c_str(),nullptr)) throw std::runtime_error("mkdir");
    Handle folder(CreateFileW(dir.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (folder.h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(folder.h,&info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) throw std::runtime_error("folder");
    std::vector<Handle> files;
    log.line(L"[真实·临时文件] 本轮目录：" + dir);
    for (unsigned i=0; i<count; ++i) {
        wstring path=dir+L"\\sample-"+std::to_wstring(i)+L".txt";
        Handle f(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if (f.h == INVALID_HANDLE_VALUE) throw std::runtime_error("new file");
        files.emplace_back(std::move(f));
    }
    log.line(batch ? L"[准备] 24 个空文件。仅用于普通目录批量测试。" : L"[准备] 仅 sample-0.txt。可将它加入核心清单；测试后请移除该条目。");
    wprintf(L"仅操作上面刚创建的文件。取消时保留临时文件，避免误触删除规则。\n");
    if (!confirm(erase ? L"确认删除这些测试文件？" : L"确认写入这些测试文件？")) { log.line(L"[取消] 已保留本轮目录。"); return; }
    ULONGLONG start=GetTickCount64(); unsigned done=0;
    for (auto& f : files) {
        // Reopen the same object after confirmation so tracing sees a fresh open.
        Handle op(ReOpenFile(f.h, (erase ? DELETE : GENERIC_WRITE) | FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT));
        BY_HANDLE_FILE_INFORMATION target{};
        if (op.h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(op.h,&target) ||
            target.nNumberOfLinks != 1 || target.nFileSizeHigh || target.nFileSizeLow ||
            (target.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) break;
        FILE_DISPOSITION_INFO mark{TRUE}; DWORD n=0;
        BOOL ok = erase ? SetFileInformationByHandle(op.h,FileDispositionInfo,&mark,sizeof mark) :
            (WriteFile(op.h,"VWLab sample",12,&n,nullptr) && n==12 && FlushFileBuffers(op.h));
        if (!ok) break;
        CloseHandle(std::exchange(f.h,INVALID_HANDLE_VALUE)); ++done;
    }
    log.line(wstring(erase ? L"[删除请求] " : L"[写入] ")+std::to_wstring(done)+L"/"+std::to_wstring(count)+
        L"，耗时 "+std::to_wstring(GetTickCount64()-start)+L" ms。请对照安全日志，不能由耗时判定拦截。");
    log.line(L"[结束] 本轮目录与剩余文件留给你核对；不递归删除、不自动移除保护条目。");
}

void registryTrial(Log& log) {
    if (!confirm(L"确认在当前用户 Software 下创建并清理独立易失测试键？")) return;
    wstring path=L"Software\\VWLab-"+nonce();
    HKEY key=nullptr; DWORD disposition=0;
    LSTATUS rc=RegCreateKeyExW(HKEY_CURRENT_USER,path.c_str(),0,nullptr,REG_OPTION_VOLATILE,KEY_SET_VALUE,nullptr,&key,&disposition);
    if (rc!=ERROR_SUCCESS) throw std::runtime_error("registry create");
    if (disposition!=REG_CREATED_NEW_KEY) { RegCloseKey(key); throw std::runtime_error("collision"); }
    DWORD marker=1;
    auto wrote=RegSetValueExW(key,L"VWLabMarker",0,REG_DWORD,reinterpret_cast<const BYTE*>(&marker),sizeof marker);
    RegCloseKey(key);
    auto removed=RegDeleteKeyW(HKEY_CURRENT_USER,path.c_str());
    log.line(L"[真实·HKCU] "+path+L"，写入返回码 "+std::to_wstring(wrote)+L"，清理返回码 "+std::to_wstring(removed));
}
}

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout),_O_U16TEXT); _setmode(_fileno(stdin),_O_U16TEXT);
    try {
        if (argc>1 && (argc!=2 || wstring(argv[1])!=L"--self-test")) return 2;
        Log log;
        if (argc==2) { drill(log,false); drill(log,true); return 0; }
        wprintf(L"\n  VirusWise  /  DEFENSE LAB     01\n\n  1   模拟  桌面退出 + 后台注册缺失\n  2   模拟  后台崩溃 + 新实例恢复\n"
                L"  3   真实  单文件写入       4   真实  单文件删除\n  5   真实  批量写入         6   真实  批量删除\n"
                L"  7   真实  HKCU 易失测试键  0   退出\n\n  不请求提权，不对真实服务或其他进程执行操作。\n  请选择：");
        wchar_t input[16]{}; if (!fgetws(input,16,stdin) || wcslen(input)!=2) return 0;
        switch(input[0]) {
        case L'1': case L'2': drill(log,input[0]==L'2'); break;
        case L'3': case L'4': case L'5': case L'6': fileTrial(log,input[0]>=L'5',input[0]==L'4'||input[0]==L'6'); break;
        case L'7': registryTrial(log); break;
        default: return 0;
        }
        wprintf(L"\n  按回车退出。"); fgetws(input,16,stdin); return 0;
    } catch (const std::exception& e) { wprintf(L"操作未完成：%hs。\n",e.what()); return 1; }
}
