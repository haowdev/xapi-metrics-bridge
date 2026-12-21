# 安全审查摘要

范围:`xapi_metrics_bridge.py`(审查时叫 `xen-exporter.py`,下表行号对应旧文件)、`Dockerfile`、`requirements.txt`、`.github` 工作流、README。

| # | 严重程度 | 文件 | 行号 | 漏洞 | 置信度 |
|---|----------|------|------|------|--------|
| 1 | 🟡 MEDIUM | xen-exporter.py | 103-112, 233-297 | Prometheus 标签注入 | 8/10 |
| 2 | 🟡 MEDIUM | xen-exporter.py | 324-340 | 默认监听 0.0.0.0,无认证、无 TLS | 7/10 |
| 3 | 🟡 MEDIUM | xen-exporter.py | 84-97, 118, 197-209 | 禁用 TLS 校验与不可信的池主节点重定向 | 7/10 |
| 4 | ⚪ LOW | requirements.txt、Dockerfile、CI | - | 供应链与容器加固 | 7/10 |

## 修复状态

行号对应审查时的旧版代码。

| # | 状态 | 修复内容 | 遗留项 |
|---|------|----------|--------|
| 1 | 已修复 | 所有标签值转义 `\`、`"`、换行;指标名和标签名只保留 `[a-zA-Z0-9_]`;有注入测试 | 无 |
| 2 | 部分修复 | 默认监听 `127.0.0.1`(容器镜像仍为 `0.0.0.0`);只服务 `/metrics`;结果缓存 5 秒;`XEN_USER` 必填,不再默认 `root`;登录失败按 15 秒起指数退避 | 端点本身仍无认证和 TLS,需要防火墙或反向代理 |
| 3 | 部分修复 | 新增 `XEN_CA_FILE`、`XEN_SSL_CHECK_HOSTNAME`、`XEN_PASSWORD_FILE`;`rrd_updates` 默认用 XAPI 会话认证,不再发送密码;池主节点从 `Failure.details` 解析并校验;禁止 HTTP 重定向;布尔值严格解析;关闭校验时启动会告警;日志中的 `session_id` 已脱敏 | 仍允许 `XEN_SSL_VERIFY=false`;`session_id` 方式已在真实 XCP-ng 池上验证(见下),失败时仍会自动回退到 Basic |
| 4 | 已修复 | 依赖带哈希锁定;基础镜像固定到 Python 3.13 的摘要;容器以非 root 用户运行;CI 动作固定到提交 SHA,发布 `latest`、`sha-*`、版本标签,开启 provenance 和 SBOM | 基础镜像摘要和依赖需要定期手动更新(可启用 Dependabot) |

## 验证

xen-api 源码核对(`ocaml/xapi/xapi_http.ml`、`rrdd_proxy.ml`):`rrd_updates` 由 xapi 转发给 rrdd,认证在 xapi 的 `with_context` 里完成,会话 ID 从 cookie 或查询参数 `session_id` 读取(`lookup_param_of_req`),Basic 认证则每次请求都新建并销毁一个会话。因此用 `session_id` 在设计上可行,并且比 Basic 少一次登录。

真实环境测试(2 台主机的 XCP-ng 池,镜像 `xapi-metrics-bridge:local`,`XEN_SSL_VERIFY=false`,root 账号):
- `host` 和 `pool` 两种模式都成功,所有主机 `xen_host_up 1`;日志中没有回退到 Basic 的记录,说明主机接受了 `session_id`。
- 与改动前的版本对比(池模式,同一台主机):指标系列完全一致(932 个系列,标签排序后 0 差异;旧版标签顺序是随机的)。
- 预热后每次抓取耗时约 0.17–0.25 秒,旧版约 0.47–0.60 秒;首次抓取(需要填充名称缓存)约 0.8 秒。样本很少,仅供参考。
- 证书校验(`XEN_CA_FILE`,从两台主机取回的自签名证书,SAN 含各自 IP):
  - 不配置 CA:拒绝连接,`xen_host_up 0`,日志为 `self-signed certificate`。
  - 固定两台主机的证书,池模式:两台都是 `xen_host_up 1`(主机名校验开启)。
  - 只固定一台的证书,池模式:该台为 1,另一台为 0(`CERTIFICATE_VERIFY_FAILED`)。
  - 用另一台主机的证书去连:拒绝连接。
  - 用证书里没有的名称连接:`XEN_SSL_CHECK_HOSTNAME=true` 时报 `Hostname mismatch`,设为 `false` 时通过。
  - 注意:每台池成员的证书不同,池模式下 `XEN_CA_FILE` 要包含所有主机的证书(可以把多个 PEM 拼在一个文件里)。
- 没有测试:非 root 只读账号、真实主机的 Basic 回退。

- 25 个单元测试在 Python 3.13 容器中通过。
- 用模拟的 HTTPS XAPI 对构建出的镜像做了端到端测试:CA 固定后校验通过、不信任证书时拒绝连接并报告 `xen_host_up 0`、恶意 VM 名称被转义、错误密码只尝试一次登录后退避、4 次抓取只产生 2 次登录、`rrd_updates` 未使用 Basic 认证。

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
