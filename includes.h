#pragma once
#include <cstdint>
#include <Windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <psapi.h>
#include <cstdio>
#include <cstring>
#include "utils/lazy_importer.h"
#include "utils/utils.h"
#include "utils/xor.h"
#include "Driver/Driver.h"
#include "Inject/inject.h"

inline void inj_log(const char* msg) {
	char path[MAX_PATH] = { 0 };
	GetTempPathA(MAX_PATH, path);
	strcat_s(path, sizeof(path), "injector_log.txt");
	FILE* f = nullptr;
	if (fopen_s(&f, path, "a") == 0 && f) {
		fprintf(f, "%s\n", msg);
		fclose(f);
	}
}
