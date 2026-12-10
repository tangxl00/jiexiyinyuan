#!/usr/bin/env python3
# 给 blutter 的 ElfHelper.cpp 加真正的 Mach-O snapshot 解析，替换坏桩。
# 依据 52pojie《iOS Flutter应用会员逻辑分析与静态补丁》C++ 侧加载方案，
# 结构体统一用 Dart SDK 的 dart::mach_o（Linux 上无 macOS 系统头文件）。
import sys

p = sys.argv[1] if len(sys.argv) > 1 else 'blutter/src/ElfHelper.cpp'
s = open(p, encoding='utf-8').read()

# 1) 打开 mach_o.h include（Dart 3.12 有该头文件，此前被注释掉了）
s = s.replace('//#include <platform/mach_o.h>', '#include <platform/mach_o.h>')

# 2) 在 "using namespace dart::elf;" 之后插入 Mach-O 解析辅助代码
anchor = 'using namespace dart::elf;'
macho_code = r'''

// ===== Mach-O (iOS App.framework/App) support =====
// Reuse Dart SDK's dart::mach_o structs (no macOS system headers on Linux).
struct MachOImageInfo {
	const uint8_t* base;
	std::vector<std::pair<uint64_t, uint64_t>> segs; // (vmaddr, fileoff)
	uint32_t symoff, nsyms, stroff, strsize;
};
static const uint8_t* macho_resolve(const MachOImageInfo& mi, uint64_t vmaddr) {
	for (const auto& seg : mi.segs) {
		if (vmaddr >= seg.first) return mi.base + seg.second + (vmaddr - seg.first);
	}
	return nullptr;
}
static MachOImageInfo parse_macho(const uint8_t* base) {
	using namespace dart::mach_o;
	MachOImageInfo mi; mi.base = base; mi.symoff = mi.nsyms = mi.stroff = mi.strsize = 0;
	const auto* hdr = reinterpret_cast<const mach_header_64*>(base);
	if (hdr->magic != MH_MAGIC_64)
		throw std::invalid_argument("Mach-O: expect 64-bit little-endian header");
	const uint8_t* p = base + sizeof(mach_header_64);
	for (uint32_t i = 0; i < hdr->ncmds; i++) {
		const auto* lc = reinterpret_cast<const load_command*>(p);
		if (lc->cmd == LC_SEGMENT_64) {
			const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
			mi.segs.push_back({seg->vmaddr, seg->fileoff});
		} else if (lc->cmd == LC_SYMTAB) {
			const auto* sym = reinterpret_cast<const symtab_command*>(lc);
			mi.symoff = sym->symoff; mi.nsyms = sym->nsyms;
			mi.stroff = sym->stroff; mi.strsize = sym->strsize;
		}
		p += lc->cmdsize;
	}
	return mi;
}
static const uint8_t* macho_find_symbol(const MachOImageInfo& mi, const char* want) {
	using namespace dart::mach_o;
	const char* strtab = reinterpret_cast<const char*>(mi.base + mi.stroff);
	const auto* nl = reinterpret_cast<const nlist*>(mi.base + mi.symoff);
	for (uint32_t i = 0; i < mi.nsyms; i++) {
		const char* name = strtab + nl[i].n_idx;
		if (strcmp(name, want) == 0 && (nl[i].n_type & N_TYPE) != N_UNDEF) {
			return macho_resolve(mi, nl[i].n_value);
		}
	}
	return nullptr;
}
static LibAppInfo findSnapshotsMachO(const uint8_t* base) {
	MachOImageInfo mi = parse_macho(base);
	const uint8_t* vm_data  = macho_find_symbol(mi, "_kDartVmSnapshotData");
	const uint8_t* vm_text  = macho_find_symbol(mi, "_kDartVmSnapshotInstructions");
	const uint8_t* iso_data = macho_find_symbol(mi, "_kDartIsolateSnapshotData");
	const uint8_t* iso_text = macho_find_symbol(mi, "_kDartIsolateSnapshotInstructions");
	if (vm_data && vm_text && iso_data && iso_text) {
		// 4 separate symbols (Wuyu App layout)
		return LibAppInfo{ .lib = base,
			.vm_snapshot_data = vm_data, .vm_snapshot_instructions = vm_text,
			.isolate_snapshot_data = iso_data, .isolate_snapshot_instructions = iso_text };
	}
	// fused snapshot: only 2 symbols, VM/isolate share one pair of blobs
	const uint8_t* data = macho_find_symbol(mi, "_kDartSnapshotData");
	const uint8_t* text = macho_find_symbol(mi, "_kDartSnapshotText");
	if (data && text) {
		return LibAppInfo{ .lib = base,
			.vm_snapshot_data = data, .vm_snapshot_instructions = text,
			.isolate_snapshot_data = data, .isolate_snapshot_instructions = text };
	}
	throw std::invalid_argument("Mach-O: Cannot find Dart snapshot symbols (4 separate or 2 fused)");
}
'''
if anchor in s and 'findSnapshotsMachO' not in s:
    s = s.replace(anchor, anchor + '\n' + macho_code, 1)

# 3) 替换坏桩分支
old_block = '''#if defined(DART_TARGET_OS_MACOS)
	// Note: only new dart version getting snapshots from load command
	// <=2.17, use EXPORT name
	// <= v2.18,  load from sub SEGMENT_64, named "__CUSTOM" and section named "__dart_app_snap"
	// >= 2.19, LC_NOTE command is used
	auto header = (dart::mach_o::mach_header_64*)lib;
	switch (header->magic) {
	case dart::mach_o::MH_MAGIC:
	case dart::mach_o::MH_CIGAM:
		throw std::invalid_argument("Mach-O: Support only 64 bits");
	case dart::mach_o::MH_CIGAM_64:
		throw std::invalid_argument("Mach-O: Expected a host endian header");
	case dart::mach_o::MH_MAGIC_64:
		return size >= sizeof(mach_o::mach_header_64);
	default:
		throw std::invalid_argument("Mach-O: Invalid magic header");
	}
#else'''
new_block = '''#if defined(DART_TARGET_OS_MACOS)
	// Mach-O (iOS App.framework/App): detect magic, then parse via LC_SYMTAB
	uint32_t magic = *(uint32_t*)lib;
	if (magic == 0xfeedfacf) { // MH_MAGIC_64 (little-endian host)
		return findSnapshotsMachO(elf);
	}
	throw std::invalid_argument("Mach-O: Invalid or unsupported magic header");
#else'''
if old_block in s:
    s = s.replace(old_block, new_block, 1)
    print('replaced MapLibAppSo Mach-O branch')
else:
    print('WARN: old Mach-O block not found')

open(p,'w',encoding='utf-8').write(s)
print('ElfHelper.cpp patched, lines:', len(s.splitlines()))
