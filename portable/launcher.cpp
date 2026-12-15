#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <filesystem>
#include <string>
#include <vector>
namespace fs = std::filesystem;
using std::wstring;

// Inverse of Windows CRT argument splitting, including trailing backslashes.
static wstring quote(const wstring& arg) {
    wstring out=L"\"";
    size_t slash=0;
    for (auto ch:arg) {
        if(ch==L'\\'){++slash;continue;}
        out.append(ch==L'"'?2*slash+1:slash,L'\\');
        slash=0;
        out+=ch;
    }
    out.append(2*slash,L'\\');
    return out+L"\"";
}
static int launch(int argc,wchar_t** argv,bool gui){
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32|LOAD_LIBRARY_SEARCH_APPLICATION_DIR))return 2;
    std::vector<wchar_t> buf(32768);
    DWORD n=GetModuleFileNameW(nullptr,buf.data(),DWORD(buf.size()));
    if(!n||n>=buf.size())return 3;
    auto dir=fs::path(buf.data()).parent_path();
    auto python=dir/L"runtime"/L"python.exe",app=dir/L"app";
    if(!fs::is_regular_file(python)||!fs::is_regular_file(app/L"cm.py"))return 4;
    if(!GetEnvironmentVariableW(L"CM_HOME",nullptr,0)){
        DWORD len=GetEnvironmentVariableW(L"LOCALAPPDATA",buf.data(),DWORD(buf.size()));
        if(!len||len>=buf.size())return 5;
        auto root=fs::path(buf.data())/L"ClusterMemory";
        for(auto name:{L"state",L"logs",L"settings",L"cache",L"recovery"})fs::create_directories(root/name);
        if(!SetEnvironmentVariableW(L"CM_HOME",(root/L"state").c_str()))return 6;
    }else{
        DWORD len=GetEnvironmentVariableW(L"CM_HOME",buf.data(),DWORD(buf.size()));
        if(!len||len>=buf.size()||!SetEnvironmentVariableW(L"CM_HOME",fs::absolute(buf.data()).c_str()))return 7;
    }
#ifdef CM_OWNER
    if(!fs::is_regular_file(app/L"plugins"/L"OwnerBroker"/L"external_review.py"))return 4;
    wstring line=quote(python.native())+L" -I -B -m plugins.OwnerBroker.external_review";
#else
    wstring line=quote(python.native())+L" -I -B "+quote((app/L"cm.py").native());
    if(gui)line+=L" ui";
    else for(int i=1;i<argc;++i)line+=L" "+quote(argv[i]);
#endif
    STARTUPINFOW si{};si.cb=sizeof(si);
    PROCESS_INFORMATION pi{};
    if(!CreateProcessW(python.c_str(),line.data(),nullptr,nullptr,!gui,gui?CREATE_NO_WINDOW:0,
                       nullptr,app.c_str(),&si,&pi))return 8;
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess,INFINITE);
    DWORD rc=1;GetExitCodeProcess(pi.hProcess,&rc);CloseHandle(pi.hProcess);
    return int(rc);
}
#ifdef CM_GUI
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int){
    int code=1;
    try{code=launch(0,nullptr,true);}catch(...){}
#ifdef CM_OWNER
    if(code)MessageBoxW(nullptr,L"Unable to open the local Owner review. Check the complete extracted package.",L"Cluster Memory",MB_ICONERROR);
#else
    if(code)MessageBoxW(nullptr,L"Unable to open the local UI. Run cm.exe doctor or cm.exe ui --port 0.",L"Cluster Memory",MB_ICONERROR);
#endif
    return code;
}
#else
int wmain(int argc,wchar_t** argv){
    try{return launch(argc,argv,false);}catch(...){return 1;}
}
#endif
