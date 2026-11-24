"""编码识别链：BOM → 严格 UTF-8 → 无 BOM UTF-16 启发式 → GB18030 → cp1252(低置信) → 未识别。

- 未识别时按 UTF-8 容错解码并在 UI 明示"编码不确定"，绝不冒充解码成功。
- UTF-16 文件整文件按 UTF-16 流式处理（块内按 2 字节换行模式切行）。
"""
import sys

_BOMS = [
    (b"\xef\xbb\xbf", "utf-8-sig", 1.0, "UTF-8 BOM"),
    (b"\x00\x00\xfe\xff", "utf-32-be", 1.0, "UTF-32BE BOM"),
    (b"\xff\xfe\x00\x00", "utf-32-le", 1.0, "UTF-32LE BOM"),
    (b"\xfe\xff", "utf-16-be", 1.0, "UTF-16BE BOM"),
    (b"\xff\xfe", "utf-16-le", 1.0, "UTF-16LE BOM"),
]


def detect_encoding(data: bytes) -> dict:
    """data: 文件头部样本（建议 ≥64KB）。返回 {encoding, confidence, note}。"""
    for bom, enc, conf, note in _BOMS:
        if data.startswith(bom):
            return {"encoding": enc, "confidence": conf, "note": note}
    # 严格 UTF-8 校验
    try:
        data.decode("utf-8", "strict")
        return {"encoding": "utf-8", "confidence": 1.0, "note": "严格 UTF-8 校验通过"}
    except UnicodeDecodeError:
        pass
    n = len(data)
    # 无 BOM UTF-16 启发式：零字节位置分布
    if n >= 64:
        half = n // 2
        z_even = data[0::2].count(0)
        z_odd = data[1::2].count(0)
        if z_even / half > 0.25 and z_even > z_odd * 3:
            return {"encoding": "utf-16-be", "confidence": 0.6, "note": "零字节分布启发式（无 BOM）"}
        if z_odd / half > 0.25 and z_odd > z_even * 3:
            return {"encoding": "utf-16-le", "confidence": 0.6, "note": "零字节分布启发式（无 BOM）"}
    # 非 ASCII 占比（用于区分 GBK 与 8-bit 编码）
    non_ascii = sum(1 for b in data if b > 0x7F) / max(n, 1)
    try:
        data.decode("gb18030", "strict")
        if non_ascii >= 0.05:
            return {"encoding": "gb18030", "confidence": 0.9, "note": "GB18030 严格校验通过"}
    except UnicodeDecodeError:
        pass
    try:
        data.decode("cp1252", "strict")
        return {"encoding": "cp1252", "confidence": 0.3, "note": "低置信 cp1252，建议人工确认"}
    except UnicodeDecodeError:
        pass
    return {"encoding": "utf-8", "confidence": 0.0,
            "note": "编码未识别：已按 UTF-8 容错解码，请人工指定编码后重新导入"}
