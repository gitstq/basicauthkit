# BasicAuthKit

零依赖 Python 3 工具：HTTP Basic Auth 头编解码 + `.htpasswd` 哈希格式校验、生成与凭据校验。

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

## 功能

- `Authorization: Basic ...` 头的构建与严格解析（RFC 7617，UTF-8；密码可含冒号，用户名不可含冒号）
- `WWW-Authenticate: Basic realm="...", charset="UTF-8"` 挑战头构建（防 CR/LF 头注入）
- `.htpasswd` 解析（注释/空行跳过、重复用户报错、报错只报行号不泄漏内容）
- 哈希方案识别与格式校验：`{SHA}`、`$apr1$`（Apache MD5）、`$1$`（MD5-crypt）、
  `$2a$/$2b$/$2y$`（bcrypt）、`$5$/$6$`（SHA-256/512-crypt）、明文
- 纯标准库可正确实现的部分可**生成与校验**：`$apr1$`（默认）、`{SHA}`、`$1$`
  （apr1/md5crypt 输出与 `openssl passwd` 向量一致）
- bcrypt / SHA-crypt 仅做**格式校验**（含 cost/rounds 范围），生成与校验会明确抛
  `UnsupportedSchemeError`，绝不伪造哈希——生产环境请用服务器的 `htpasswd -B`
- 凭据比较使用恒定时间 `hmac.compare_digest`

## 密码卫生

- CLI **没有** `--password` 参数：argv 会暴露在进程列表与 shell 历史里
- 密码来源：环境变量 `BASICAUTHKIT_PASSWORD`（或 `--password-env VAR`）、
  `--password-stdin`、或无回显提示输入
- 密码不落盘、不回显；`decode` 默认掩码密码，加 `--show-password` 才显示
- Basic Auth 只是 base64 编码，**必须**走 HTTPS；`{SHA}` 与明文条目已过时/不安全

## 安装

无第三方依赖，Python 3.10+。直接使用单文件模块即可：

```bash
git clone <repo-url> basicauthkit
cd basicauthkit
python3 basicauthkit.py --help
```

或把 `basicauthkit.py` 拷到你的项目里 `import basicauthkit`。

## CLI 用法

```bash
# 生成 Authorization 头（密码经环境变量传入，不出现在命令行）
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py encode alice
# Basic YWxpY2U6d29uZGVybGFuZA==

# 解析头（密码默认掩码）
python3 basicauthkit.py decode 'Basic YWxpY2U6d29uZGVybGFuZA=='
# username: alice
# password: ********

# 生成 .htpasswd 行（默认 apr1，随机盐；输出重定向由你决定，本工具不写文件）
printf '%s\n' 'wonderland' | python3 basicauthkit.py hash alice --password-stdin
# alice:$apr1$Ab3./xYz$....

# 校验凭据（退出码 0=ok，1=failed，2=错误）
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py verify alice --file .htpasswd

# 识别/校验哈希格式（可传整行 user:hash）
python3 basicauthkit.py check 'alice:$2y$12$....'
# scheme: bcrypt / valid: yes / cost: 12 / can_verify: no

# 挑战头
python3 basicauthkit.py challenge api
# Basic realm="api", charset="UTF-8"
```

## API

```python
import basicauthkit as b

header = b.encode_basic("alice", "wonderland")      # 'Basic YWxpY2U6...'
user, pw = b.decode_basic(header)                    # ('alice', 'wonderland')
b.credentials_match(header, "alice", "wonderland")  # True（恒定时间）
b.build_challenge("api")                             # 'Basic realm="api", charset="UTF-8"'
b.redact_authorization(header)                       # 'Basic <redacted>'（日志安全）

line = b.generate_htpasswd_line("alice", "wonderland")          # apr1，随机盐
b.generate_hash("password", "sha1")                             # '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g='
b.validate_hash("$2y$12$" + "A" * 53)                           # HashInfo(scheme='bcrypt', valid=True, cost=12, can_verify=False)
b.verify_password("password", "$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")  # True
entries = b.parse_htpasswd(open(".htpasswd").read())
b.verify_credentials("alice", "wonderland", entries)            # bool
```

异常：`BasicAuthError`（格式错误）、`UnsupportedSchemeError`（bcrypt/SHA-crypt 的生成/校验）。

## 方案支持矩阵

| 方案 | 识别/格式校验 | 生成 | 校验密码 |
|---|---|---|---|
| `$apr1$` Apache MD5 | ✅ | ✅ | ✅ |
| `{SHA}` SHA-1（过时） | ✅ | ✅ | ✅ |
| `$1$` MD5-crypt | ✅ | ✅ | ✅ |
| `$2a$/$2b$/$2y$` bcrypt | ✅ | ❌（用 `htpasswd -B`） | ❌ |
| `$5$/$6$` SHA-crypt | ✅ | ❌ | ❌ |
| 明文 | ✅（标记不安全） | ❌ | ✅ |

## 测试

```bash
python3 -m unittest -v   # 46 个测试
```

## 许可证

MIT，见 [LICENSE](LICENSE)。
