"""调用 Windows 原生 kernel32 资源 API 将多层 .ico 嵌入 .exe 可执行文件。"""

import ctypes
import struct
import sys
from ctypes import wintypes
from pathlib import Path

RT_ICON = 3
RT_GROUP_ICON = 14
LANG_NEUTRAL_SUBLANG_DEFAULT = 0x0400  # MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL) = 0


def parse_ico(ico_bytes: bytes):
    """解析 ICO 二进制结构，返回 (id_count, entries_list)。"""
    reserved, ico_type, count = struct.unpack_from("<HHH", ico_bytes, 0)
    if reserved != 0 or ico_type != 1 or count == 0:
        raise ValueError("无效的 ICO 文件头")
    entries = []
    offset = 6
    for idx in range(count):
        width, height, color_count, res2, planes, bit_count, bytes_in_res, img_offset = (
            struct.unpack_from("<BBBBHHII", ico_bytes, offset)
        )
        offset += 16
        img_data = ico_bytes[img_offset : img_offset + bytes_in_res]
        if len(img_data) != bytes_in_res:
            raise ValueError(f"ICO 第 {idx} 层数据不完整")
        entries.append(
            {
                "width": width,
                "height": height,
                "color_count": color_count,
                "reserved": res2,
                "planes": planes if planes else 1,
                "bit_count": bit_count if bit_count else 32,
                "bytes_in_res": bytes_in_res,
                "data": img_data,
                "id": idx + 1,
            }
        )
    return entries


def build_group_icon_dir(entries) -> bytes:
    """构造 PE 资源节所需的 GRPICONDIR 结构（每个目录项 14 字节）。"""
    header = struct.pack("<HHH", 0, 1, len(entries))
    body = bytearray()
    for e in entries:
        body.extend(
            struct.pack(
                "<BBBBHHIH",
                e["width"],
                e["height"],
                e["color_count"],
                e["reserved"],
                e["planes"],
                e["bit_count"],
                e["bytes_in_res"],
                e["id"],
            )
        )
    return header + bytes(body)


def embed_ico_into_exe(exe_path: Path, ico_path: Path) -> None:
    """将 ICO 所有图层与 GROUP_ICON 写入目标 PE 可执行文件。"""
    ico_bytes = ico_path.read_bytes()
    entries = parse_ico(ico_bytes)
    group_bytes = build_group_icon_dir(entries)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    kernel32.BeginUpdateResourceW.restype = wintypes.HANDLE
    kernel32.UpdateResourceW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.WORD,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.UpdateResourceW.restype = wintypes.BOOL
    kernel32.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    kernel32.EndUpdateResourceW.restype = wintypes.BOOL

    handle = kernel32.BeginUpdateResourceW(str(exe_path), False)
    if not handle:
        raise OSError(f"BeginUpdateResourceW 失败: err={ctypes.get_last_error()}")

    success = False
    try:
        for e in entries:
            buf = ctypes.create_string_buffer(e["data"], len(e["data"]))
            ok = kernel32.UpdateResourceW(
                handle,
                ctypes.cast(RT_ICON, wintypes.LPCWSTR),
                ctypes.cast(e["id"], wintypes.LPCWSTR),
                0,
                ctypes.cast(buf, wintypes.LPVOID),
                len(e["data"]),
            )
            if not ok:
                raise OSError(f"UpdateResourceW RT_ICON id={e['id']} 失败: err={ctypes.get_last_error()}")

        grp_buf = ctypes.create_string_buffer(group_bytes, len(group_bytes))
        ok = kernel32.UpdateResourceW(
            handle,
            ctypes.cast(RT_GROUP_ICON, wintypes.LPCWSTR),
            ctypes.cast(1, wintypes.LPCWSTR),
            0,
            ctypes.cast(grp_buf, wintypes.LPVOID),
            len(group_bytes),
        )
        if not ok:
            raise OSError(f"UpdateResourceW RT_GROUP_ICON 失败: err={ctypes.get_last_error()}")
        success = True
    finally:
        end_ok = kernel32.EndUpdateResourceW(handle, not success)
        if success and not end_ok:
            raise OSError(f"EndUpdateResourceW 提交失败: err={ctypes.get_last_error()}")

    print(f"成功将 {len(entries)} 层图标嵌入 {exe_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("用法: python embed_icon.py <exe_path> <ico_path>", file=sys.stderr)
        sys.exit(1)
    embed_ico_into_exe(Path(sys.argv[1]), Path(sys.argv[2]))
