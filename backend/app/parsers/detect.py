"""格式自动识别：采样行 → (format_key, 置信度, 说明)。"""
from .nginx import CLF_RE, NginxErrorParser
from .apache import APACHE_ERROR_RE

NGINX_ERROR_RE = NginxErrorParser._RE


def detect_format(lines: list[str]) -> tuple[str, float, str]:
    """lines: 文件头部若干非空行。返回 (key, confidence, note)。"""
    for ln in lines[:80]:
        if ln.startswith("#Fields:"):
            return "iis_w3c", 1.0, "发现 #Fields 指令"
    n = len([l for l in lines if l.strip()])
    if n == 0:
        return "unknown", 0.0, "样本为空"
    hit_clf = sum(1 for ln in lines if ln.strip() and CLF_RE.match(ln))
    if hit_clf / n >= 0.6:
        return "clf_combined", 1.0, "组合格式（Nginx/Apache）命中"
    hit_ng = sum(1 for ln in lines if ln.strip() and NGINX_ERROR_RE.match(ln))
    if hit_ng / n >= 0.6:
        return "nginx_error", 1.0, "Nginx error.log 格式命中"
    hit_ap = sum(1 for ln in lines if ln.strip() and APACHE_ERROR_RE.match(ln))
    if hit_ap / n >= 0.6:
        return "apache_error", 1.0, "Apache error.log 格式命中"
    first = lines[0].split()
    if len(first) >= 12 and first[0].count("-") == 2 and len(first[0]) == 10:
        return "unknown", 0.5, "疑似 IIS 日志但缺少 #Fields，请配置字段后重试"
    return "unknown", 0.0, "无法自动识别，请手动指定格式或配置自定义模板"
