#pragma execution_character_set("utf-8")
#include "includes.h"
#include <iostream>
#include "xorstr.hpp"
#include <tlhelp32.h>
#include <fstream>
#include <filesystem>
#include <string>
#include <random>
#include <iostream>
#include <tlhelp32.h>
#include <tchar.h>
#include <fstream>
#include <filesystem>
#include "log.h"
#include <kdm_API.h>
#include "Image/DrvImage.h"
#include "utils/Dynamic Instruction.hpp"
#include "Compiler/Compiler.hpp"
#include "utils/Export Spoof.h"
#include "Protection/Protection.hpp"
#define MAKE_VECTOR_FROM_ARRAY(arr) std::vector<uint8_t>(arr, arr + sizeof(arr))



__forceinline std::string random_str() {
	std::random_device dev;
	std::mt19937 gen(dev());
	static std::string random = { };
	static std::string random_t = xor_a("123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
	int len = std::uniform_int_distribution(15, 30)(gen);
	for (int i = 0; i < len; ++i) {
		const int npos = std::uniform_int_distribution(0, static_cast<int>(random_t.size() - 1))(gen);
		random.push_back(random_t.at(npos));
	}

	return random;
}

auto main() -> int
{
#ifdef __BUILD_COMPILE_TO_LOCAL
		CCompiler::BuildToLocalte("fakepitch.dll");
	return 0;
#endif
	DYNAMIC_INSTRUCTION
		SPOOF_FUNC

	inj_log("main: iniciando");

	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);
	SPOOF_CALL(LI_FN(setlocale).forwarded_safe_cached())(LC_ALL, xor_a(".UTF-8"));
	std::string title = random_str();
	SPOOF_CALL(LI_FN(SetConsoleTitleA).forwarded_safe_cached())(title.c_str());

	Protection::Setup();


	auto buf = MAKE_VECTOR_FROM_ARRAY(DrvImage);
	if (!MapDriverFromMemory(buf)) {
		inj_log("main: falha ao mapear o driver");
		skar_text->skar_error(xor_a("Falha ao mapear o driver"));
		SPOOF_CALL(LI_FN(system).forwarded_safe_cached())(xor_a("pause"));
		return -1;
	}

	Inject* inject = new Inject();
	skar_text->skar_debug(xor_a("Pedro Injector."));

	
	wchar_t module_path[MAX_PATH] = { 0 };
	DWORD module_len = GetModuleFileNameW(NULL, module_path, MAX_PATH);
	wchar_t* module_slash = (module_len > 0 && module_len < MAX_PATH) ? wcsrchr(module_path, L'\\') : NULL;
	if (!module_slash)
	{
		inj_log("main: não foi possível resolver a pasta do injector");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível resolver o caminho do Injector.exe.\n"));
		SPOOF_CALL(LI_FN(system).forwarded_safe_cached())(xor_a("pause"));
		return -1;
	}
	*(module_slash + 1) = L'\0';

	wchar_t dll_path_buffer[MAX_PATH] = { 0 };
	if (swprintf_s(dll_path_buffer, MAX_PATH, L"%lsvelocity-cs2-full-log.dll", module_path) < 0)
	{
		inj_log("main: não foi possível montar o caminho da DLL");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível montar o caminho da DLL.\n"));
		SPOOF_CALL(LI_FN(system).forwarded_safe_cached())(xor_a("pause"));
		return -1;
	}

	wchar_t* dll_path = dll_path_buffer;
	wchar_t* process_name = xor_w(L"cs2.exe");
	if (__argc >= 2 && __wargv[1] && __wargv[1][0]) process_name = __wargv[1];

	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("DLL: %ls\n"), dll_path);
	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Alvo: %ls\n"), process_name);
	SPOOF_CALL(LI_FN(Sleep).forwarded_safe_cached())(5000);
	inj_log("main: chamando injeção");
	bool ok = inject->inject_module_from_file_to_process_by_name(process_name, dll_path);
	inj_log(ok ? "main: injeção retornou sucesso" : "main: injeção retornou falha");
	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Resultado: %d\n"), (int)ok);
	SPOOF_CALL(LI_FN(system).forwarded_safe_cached())(xor_a("pause"));
	
}
