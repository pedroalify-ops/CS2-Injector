#pragma once
#include "../includes.h"
#include <vector>

class Inject
{
public:
	Inject() {};
	~Inject() {};
	bool inject_module_from_file_to_process_by_name(const wchar_t* process_name, const wchar_t* dll_path);

private:

};

