"""解析器注册：按格式行(parser_type/template/fields)构造解析器实例。"""
import json

from .base import LogParser
from .nginx import ClfParser, NginxErrorParser, NginxTemplateParser
from .apache import ApacheErrorParser, ApacheTemplateParser
from .iis import IisW3cParser


def get_parser(parser_type: str, template: str | None = None,
               fields_json: str | None = None,
               options: dict | None = None) -> LogParser:
    options = options or {}
    server_tz = options.get("server_tz") or None
    if parser_type in ("clf_combined", "clf_common"):
        return ClfParser()
    if parser_type == "nginx_error":
        return NginxErrorParser(server_tz=server_tz)
    if parser_type == "apache_error":
        return ApacheErrorParser(server_tz=server_tz)
    if parser_type == "iis_w3c":
        return IisW3cParser()
    if parser_type == "iis_fields":
        return IisW3cParser(fields=json.loads(fields_json or "[]"))
    if parser_type == "nginx_template":
        return NginxTemplateParser(template or "", trusted_proxy=bool(options.get("trusted_proxy")))
    if parser_type == "apache_template":
        return ApacheTemplateParser(template or "")
    raise ValueError(f"未知解析器类型：{parser_type}")
