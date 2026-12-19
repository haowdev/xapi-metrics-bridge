# 安全审查摘要

范围:`xen-exporter.py`、`Dockerfile`、`requirements.txt`、`.github` 工作流、README。

| # | 严重程度 | 文件 | 行号 | 漏洞 | 置信度 |
|---|----------|------|------|------|--------|
| 1 | 🟡 MEDIUM | xen-exporter.py | 103-112, 233-297 | Prometheus 标签注入 | 8/10 |
| 2 | 🟡 MEDIUM | xen-exporter.py | 324-340 | 默认监听 0.0.0.0,无认证、无 TLS | 7/10 |
| 3 | 🟡 MEDIUM | xen-exporter.py | 84-97, 118, 197-209 | 禁用 TLS 校验与不可信的池主节点重定向 | 7/10 |
| 4 | ⚪ LOW | requirements.txt、Dockerfile、CI | - | 供应链与容器加固 | 7/10 |

## 1. Prometheus 标签注入(中危)

VM、SR、主机的名称标签,以及 SR 的 `type` 和 `content_type`,通过 f-string 直接写入 Prometheus 文本格式,没有转义 `"`、`\` 和换行。拥有重命名权限的用户可以把 VM 命名为 `x"} 1\nxen_host_up{host_ip="10.0.0.5"} 0\n#`,从而注入或伪造任意指标、污染 Grafana 变量,或使整个抓取因解析错误而失败。

修复:对所有标签值转义(`\` → `\\`,`"` → `\"`,换行 → `\n`),或改用 `prometheus_client` 生成输出。`host_ip` 也要转义。

## 2. 默认监听 0.0.0.0 且无认证(中危)

`BIND` 默认为 `0.0.0.0`,服务没有认证、没有 TLS,也不检查路径,任何 GET 请求都会执行 `collect_metrics()`。能访问 9100 端口的人可以获取完整的虚拟化清单,并且每次请求都会用配置的账号(默认 `root`)登录 XAPI。

修复:
- 默认绑定 `127.0.0.1`,或放在带 TLS 和基本认证的反向代理之后。
- 只提供 `/metrics`,其他路径返回 404。
- 对结果做短时间缓存,避免抓取频率驱动 XAPI 登录。
- 文档中建议使用专用的只读 XAPI 账号,并把 `XEN_USER` 的默认值改为非 `root`。

## 3. 禁用 TLS 校验与不可信的池主节点重定向(中危)

README 示例使用 `XEN_SSL_VERIFY=false` 并在环境变量中写明文密码。禁用校验后,XenAPI 登录和 `rrd_updates` 请求(携带 Basic 认证头)都会接受任意证书,中间人可截获 root 凭据。

`collect_poolmaster` 用正则从异常文本中提取 IP,并用同一凭据登录该地址,没有校验它是否属于池成员;`len(ma) > 1` 的判断也很可能是错的。

修复:
- 从示例中移除 `XEN_SSL_VERIFY=false`,增加 `XEN_CA_FILE` 或证书固定选项以支持自签名证书。
- 从 `Failure.details[1]` 解析主节点地址,而不是用正则匹配 `str(e)`,并校验重定向目标。
- 支持 `XEN_PASSWORD_FILE` 或 Docker secrets,代替内联密码。

## 4. 供应链与容器加固(低危)

- `requirements.txt` 未固定版本、没有哈希;基础镜像 `python:3.10-alpine` 是可变标签,且 Python 3.10 已停止获得安全更新。
- Dockerfile 没有 `USER`,容器以 root 运行,同时环境变量里持有 root 级别的 hypervisor 凭据。
- CI 只发布 `:latest`,没有版本或 SHA 标签,也没有构建溯源或 SBOM。

修复:固定依赖版本并加哈希(`pip-compile --generate-hashes`);使用受支持且按摘要固定的 Python 基础镜像;添加非 root 的 `USER`;发布版本或 SHA 标签,并启用构建溯源和 SBOM。
