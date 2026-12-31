#pragma execution_character_set("utf-8")
#include <vector>
#include <string>
#include "Inject.h"
#include "../utils/Dynamic Instruction.hpp"
#include "../Compiler/Compiler.hpp"
#include "../utils/Export Spoof.h"
#include "../Protection/Protection.hpp"


 

static bool IsValidateExecutableImage(void* pImageBase) {
	DYNAMIC_INSTRUCTION
		const PIMAGE_DOS_HEADER pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(pImageBase);
	if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
		return false;
	}

	const PIMAGE_NT_HEADERS64 pNtHeader = reinterpret_cast<PIMAGE_NT_HEADERS64>(reinterpret_cast<uintptr_t>(pImageBase) + pDosHeader->e_lfanew);
	if (pNtHeader->Signature != IMAGE_NT_SIGNATURE) {
		return false;
	}

	return true;
}

bool Inject::inject_module_from_file_to_process_by_name(const wchar_t* process_name, const wchar_t* dll_path)
{
	DYNAMIC_INSTRUCTION

	
	wchar_t validated_dll[MAX_PATH] = { 0 };
	{
		wchar_t self_path[MAX_PATH] = { 0 };
		DWORD self_len = GetModuleFileNameW(NULL, self_path, MAX_PATH);
		wchar_t* self_slash = (self_len > 0 && self_len < MAX_PATH) ? wcsrchr(self_path, L'\\') : NULL;
		if (!self_slash)
		{
			inj_log("inject: não foi possível resolver a pasta do injector");
			SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível resolver o caminho do Injector.exe.\n"));
			return false;
		}
		*(self_slash + 1) = L'\0';

		wchar_t full_dll[MAX_PATH] = { 0 };
		DWORD full_len = GetFullPathNameW(dll_path, MAX_PATH, full_dll, NULL);
		if (full_len == 0 || full_len >= MAX_PATH)
		{
			inj_log("inject: caminho da DLL inválido");
			SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Caminho da DLL inválido.\n"));
			return false;
		}

		const wchar_t* dll_name = wcsrchr(full_dll, L'\\');
		dll_name = dll_name ? dll_name + 1 : full_dll;
		if (_wcsicmp(dll_name, L"velocity-cs2-full-log.dll") != 0)
		{
			inj_log("inject: nome da DLL incorreto");
			SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("A DLL precisa se chamar velocity-cs2-full-log.dll.\n"));
			return false;
		}

		if (swprintf_s(validated_dll, MAX_PATH, L"%lsvelocity-cs2-full-log.dll", self_path) < 0 ||
			_wcsicmp(full_dll, validated_dll) != 0)
		{
			inj_log("inject: DLL fora da pasta do injector");
			SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("A DLL precisa estar na mesma pasta do Injector.exe.\n"));
			return false;
		}

		dll_path = validated_dll;
	}

	HANDLE h_dll = CreateFileW(dll_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
	if (h_dll == INVALID_HANDLE_VALUE)
	{
		inj_log("inject: não foi possível abrir o arquivo da DLL");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível abrir a DLL: %ls\n"), dll_path);
		return false;
	}

	LARGE_INTEGER file_size = { 0 };
	if (!GetFileSizeEx(h_dll, &file_size) || file_size.QuadPart <= 0 || file_size.QuadPart > 0x40000000)
	{
		CloseHandle(h_dll);
		inj_log("inject: tamanho de DLL inválido");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Tamanho do arquivo da DLL inválido.\n"));
		return false;
	}

	std::vector<uint8_t> vecLibraryBytes(static_cast<size_t>(file_size.QuadPart));
	DWORD bytes_read = 0;
	BOOL read_ok = ReadFile(h_dll, vecLibraryBytes.data(), static_cast<DWORD>(vecLibraryBytes.size()), &bytes_read, NULL);
	CloseHandle(h_dll);

	if (!read_ok || bytes_read != static_cast<DWORD>(vecLibraryBytes.size()))
	{
		inj_log("inject: falha ao ler o arquivo da DLL");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao ler o arquivo da DLL.\n"));
		return false;
	}

	if (!IsValidateExecutableImage(vecLibraryBytes.data()))
	{
		inj_log("inject: a DLL não é um PE válido");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("O arquivo da DLL não é uma imagem PE válida.\n"));
		return false;
	}

	inj_log("inject: DLL lida e PE válido");
	Protection::Checker();

	int target_process_id = utils::get_pid_from_name(process_name);

	if (!target_process_id)
	{
		inj_log("inject: processo alvo não encontrado");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível encontrar o processo %ls!\n"), process_name);
		return false;
	}

	auto target_process_hwnd = utils::get_hwnd_of_process_id(target_process_id);
	auto thread_id = LI_FN(GetWindowThreadProcessId).forwarded_safe_cached()(target_process_hwnd, 0);

	Protection::Checker();
	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Carregando %ls em %ls (pid %d)...\n"), dll_path, process_name, target_process_id);
	SPOOF_CALL(Sleep)(1000);

	auto driver = std::make_unique<Driver>(
		xor_w(L"\\\\.\\{zxchigfysordfds-dsyfgsydfzxhcgzxjhgvsdf}"),
		target_process_id
	);

	if (!driver || driver->driver_handle == INVALID_HANDLE_VALUE)
	{
		inj_log("inject: falha ao abrir o driver");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao abrir o driver.\n"));
		return false;
	}

	inj_log("inject: driver aberto com sucesso");

	const SIZE_T path_size = (wcslen(dll_path) + 1) * sizeof(wchar_t);

	uintptr_t remote_path = 0;
	for (size_t i = 0; i < 32 && !remote_path; i++)
	{
		remote_path = driver->allocate_virtual_memory(path_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (!remote_path)
			Sleep(100);
	}

	if (!remote_path)
	{
		inj_log("inject: falha ao alocar o caminho");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao alocar o caminho da DLL no alvo.\n"));
		return false;
	}

	if (!driver->write_memory(remote_path, (uintptr_t)dll_path, static_cast<int>(path_size)))
	{
		inj_log("inject: falha ao escrever o caminho");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao escrever o caminho da DLL no alvo.\n"));
		return false;
	}

	inj_log("inject: caminho remoto escrito");

	
	
	
	
	HMODULE local_kernelbase = LI_FN(GetModuleHandleA).forwarded_safe_cached()(xor_a("kernelbase.dll"));
	HMODULE local_ntdll = LI_FN(GetModuleHandleA).forwarded_safe_cached()(xor_a("ntdll.dll"));
	uintptr_t remote_kernelbase = driver->get_base_address(L"kernelbase.dll");
	uintptr_t remote_ntdll = driver->get_base_address(L"ntdll.dll");

	uintptr_t local_llw = 0, local_exw = 0, local_nof = 0;
	if (local_kernelbase)
	{
		local_llw = reinterpret_cast<uintptr_t>(LI_FN(GetProcAddress).forwarded_safe_cached()(local_kernelbase, xor_a("LoadLibraryW")));
		local_exw = reinterpret_cast<uintptr_t>(LI_FN(GetProcAddress).forwarded_safe_cached()(local_kernelbase, xor_a("LoadLibraryExW")));
	}
	if (local_ntdll)
		local_nof = reinterpret_cast<uintptr_t>(LI_FN(GetProcAddress).forwarded_safe_cached()(local_ntdll, xor_a("NtOpenFile")));

	if (!remote_kernelbase || !remote_ntdll || !local_llw || !local_exw || !local_nof)
	{
		inj_log("inject: falha ao resolver os hooks do loader");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Não foi possível resolver as funções do loader (kernelbase=0x%llX ntdll=0x%llX).\n"),
			(unsigned long long)remote_kernelbase, (unsigned long long)remote_ntdll);
		return false;
	}

	uintptr_t remote_llw = remote_kernelbase + (local_llw - reinterpret_cast<uintptr_t>(local_kernelbase));
	uintptr_t remote_exw = remote_kernelbase + (local_exw - reinterpret_cast<uintptr_t>(local_kernelbase));
	uintptr_t remote_nof = remote_ntdll + (local_nof - reinterpret_cast<uintptr_t>(local_ntdll));

	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("kernelbase remoto=0x%llX LoadLibraryW=0x%llX LoadLibraryExW=0x%llX NtOpenFile=0x%llX\n"),
		(unsigned long long)remote_kernelbase, (unsigned long long)remote_llw,
		(unsigned long long)remote_exw, (unsigned long long)remote_nof);

	
	uint8_t orig_exw[16] = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x50, 0x33 };
	uint8_t orig_nof[16] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x33, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01 };
	{
		uint8_t tmp[16] = { 0 };
		memcpy(tmp, reinterpret_cast<const void*>(local_exw), sizeof(tmp));
		if (tmp[0] != 0xE9)
			memcpy(orig_exw, tmp, sizeof(orig_exw));
		memcpy(tmp, reinterpret_cast<const void*>(local_nof), sizeof(tmp));
		if (tmp[0] != 0xE9)
			memcpy(orig_nof, tmp, sizeof(orig_nof));
	}

	bool injected = false;
	uint8_t saved_exw[16] = { 0 }, saved_nof[16] = { 0 };
	bool read_exw = false, read_nof = false;
	bool applied_exw = false, applied_nof = false;
	DWORD old_prot_exw = PAGE_EXECUTE_READ, old_prot_nof = PAGE_EXECUTE_READ;

	HANDLE h_proc = LI_FN(OpenProcess).forwarded_safe_cached()(
		PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
		FALSE, target_process_id);

	if (!h_proc)
	{
		inj_log("inject: OpenProcess falhou");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("OpenProcess falhou (%lu).\n"), (unsigned long)LI_FN(GetLastError).forwarded_safe_cached()());
	}
	else
	{
		MEMORY_BASIC_INFORMATION mbi = { 0 };
		if (VirtualQueryEx(h_proc, reinterpret_cast<LPCVOID>(remote_exw), &mbi, sizeof(mbi)))
			old_prot_exw = mbi.Protect;
		if (VirtualQueryEx(h_proc, reinterpret_cast<LPCVOID>(remote_nof), &mbi, sizeof(mbi)))
			old_prot_nof = mbi.Protect;

		read_exw = driver->read_memory(remote_exw, reinterpret_cast<uintptr_t>(saved_exw), 16);
		read_nof = driver->read_memory(remote_nof, reinterpret_cast<uintptr_t>(saved_nof), 16);
		inj_log("inject: bytes dos hooks lidos");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Hook LoadLibraryExW: %02X %02X %02X %02X %02X; hook NtOpenFile: %02X %02X %02X %02X %02X\n"),
			saved_exw[0], saved_exw[1], saved_exw[2], saved_exw[3], saved_exw[4],
			saved_nof[0], saved_nof[1], saved_nof[2], saved_nof[3], saved_nof[4]);

		auto apply_patch = [&](uintptr_t addr, const uint8_t* orig, uint8_t* saved, bool have_read, DWORD old_prot) -> bool
		{
			if (!have_read)
				return false;
			if (memcmp(saved, orig, 16) == 0)
				return true;
			if (!driver->protect_virtual_memory(addr, 16, PAGE_EXECUTE_READWRITE))
				return false;
			bool ok = driver->write_memory(addr, reinterpret_cast<uintptr_t>(orig), 16);
			uint8_t check[16] = { 0 };
			if (ok)
				ok = driver->read_memory(addr, reinterpret_cast<uintptr_t>(check), 16) && memcmp(check, orig, 16) == 0;
			if (!ok)
				driver->protect_virtual_memory(addr, 16, old_prot);
			return ok;
		};

		
		applied_nof = (memcmp(saved_nof, orig_nof, 16) != 0);
		if (!apply_patch(remote_nof, orig_nof, saved_nof, read_nof, old_prot_nof))
		{
			inj_log("inject: falha ao remover o hook de NtOpenFile");
			SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao remover o hook de NtOpenFile.\n"));
			applied_nof = false;
		}
		else
		{
			inj_log("inject: hook de NtOpenFile removido");
			applied_exw = (memcmp(saved_exw, orig_exw, 16) != 0);
			if (!apply_patch(remote_exw, orig_exw, saved_exw, read_exw, old_prot_exw))
			{
				inj_log("inject: falha ao remover o hook de LoadLibraryExW");
				SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Falha ao remover o hook de LoadLibraryExW.\n"));
				applied_exw = false;
			}
			else
			{
				inj_log("inject: hook de LoadLibraryExW removido");
				HANDLE h_remote = LI_FN(CreateRemoteThread).forwarded_safe_cached()(
					h_proc, 0, 0,
					reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_llw),
					reinterpret_cast<LPVOID>(remote_path), 0, 0);

				if (!h_remote)
				{
					inj_log("inject: CreateRemoteThread falhou");
					SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("CreateRemoteThread falhou (%lu).\n"), (unsigned long)LI_FN(GetLastError).forwarded_safe_cached()());
				}
				else
				{
					LI_FN(WaitForSingleObject).forwarded_safe_cached()(h_remote, 15000);
					DWORD exit_code = 0;
					LI_FN(GetExitCodeThread).forwarded_safe_cached()(h_remote, &exit_code);
					SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Código de saída da thread remota (HMODULE): 0x%lX\n"), (unsigned long)exit_code);
					inj_log("inject: thread de LoadLibraryW finalizada");
					CloseHandle(h_remote);
				}
			}
		}

		
		if (applied_exw)
		{
			driver->protect_virtual_memory(remote_exw, 16, PAGE_EXECUTE_READWRITE);
			driver->write_memory(remote_exw, reinterpret_cast<uintptr_t>(saved_exw), 16);
			driver->protect_virtual_memory(remote_exw, 16, old_prot_exw);
			inj_log("inject: hook de LoadLibraryExW restaurado");
		}
		if (applied_nof)
		{
			driver->protect_virtual_memory(remote_nof, 16, PAGE_EXECUTE_READWRITE);
			driver->write_memory(remote_nof, reinterpret_cast<uintptr_t>(saved_nof), 16);
			driver->protect_virtual_memory(remote_nof, 16, old_prot_nof);
			inj_log("inject: hook de NtOpenFile restaurado");
		}

		
		const wchar_t* dll_name = wcsrchr(dll_path, L'\\');
		dll_name = dll_name ? dll_name + 1 : dll_path;
		for (int attempt = 0; attempt < 10 && !injected; ++attempt)
		{
			HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, target_process_id);
			if (snap != INVALID_HANDLE_VALUE)
			{
				MODULEENTRY32W me = { 0 };
				me.dwSize = sizeof(me);
				if (Module32FirstW(snap, &me))
				{
					do
					{
						if (_wcsicmp(me.szModule, dll_name) == 0)
						{
							injected = true;
							break;
						}
					} while (Module32NextW(snap, &me));
				}
				CloseHandle(snap);
			}
			if (!injected)
				Sleep(100);
		}

		if (injected)
			inj_log("inject: módulo encontrado na lista de módulos do alvo");
		else
			inj_log("inject: módulo NÃO encontrado na lista de módulos do alvo");

		CloseHandle(h_proc);
	}

	if (!injected)
	{
		inj_log("inject: falhou");
		SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("Injeção falhou.\n"));
		return false;
	}

	inj_log("inject: sucesso");
	SPOOF_CALL(LI_FN(printf).forwarded_safe_cached())(xor_a("DLL injetada com sucesso.\n"));
	return true;
}
