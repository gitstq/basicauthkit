# BasicAuthKit

零依賴 Python 3 工具：HTTP Basic Auth 標頭編解碼 + `.htpasswd` 雜湊格式驗證、產生與憑證驗證。

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

## 功能

- `Authorization: Basic ...` 標頭的建立與嚴格解析（RFC 7617，UTF-8；密碼可含冒號，使用者名稱不可含冒號）
- `WWW-Authenticate: Basic realm="...", charset="UTF-8"` 挑戰標頭建立（防 CR/LF 標頭注入）
- `.htpasswd` 解析（略過註解/空行、重複使用者報錯、錯誤只報行號不洩漏內容）
- 雜湊方案識別與格式驗證：`{SHA}`、`$apr1$`（Apache MD5）、`$1$`（MD5-crypt）、
  `$2a$/$2b$/$2y$`（bcrypt）、`$5$/$6$`（SHA-256/512-crypt）、明文
- 純標準函式庫可正確實作的部分可**產生與驗證**：`$apr1$`（預設）、`{SHA}`、`$1$`
  （apr1/md5crypt 輸出與 `openssl passwd` 向量一致）
- bcrypt / SHA-crypt 僅做**格式驗證**（含 cost/rounds 範圍），產生與驗證會明確拋出
  `UnsupportedSchemeError`，絕不偽造雜湊——正式環境請用伺服器的 `htpasswd -B`
- 憑證比較使用固定時間 `hmac.compare_digest`

## 密碼衛生

- CLI **沒有** `--password` 參數：argv 會暴露在行程清單與 shell 歷史裡
- 密碼來源：環境變數 `BASICAUTHKIT_PASSWORD`（或 `--password-env VAR`）、
  `--password-stdin`、或無回顯提示輸入
- 密碼不落盤、不回顯；`decode` 預設遮罩密碼，加 `--show-password` 才顯示
- Basic Auth 只是 base64 編碼，**必須**走 HTTPS；`{SHA}` 與明文條目已過時/不安全

## 安裝

無第三方依賴，Python 3.10+。直接使用單檔模組即可：

```bash
git clone <repo-url> basicauthkit
cd basicauthkit
python3 basicauthkit.py --help
```

或把 `basicauthkit.py` 複製到你的專案裡 `import basicauthkit`。

## CLI 用法

```bash
# 產生 Authorization 標頭（密碼經環境變數傳入，不出現在命令列）
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py encode alice
# Basic YWxpY2U6d29uZGVybGFuZA==

# 解析標頭（密碼預設遮罩）
python3 basicauthkit.py decode 'Basic YWxpY2U6d29uZGVybGFuZA=='
# username: alice
# password: ********

# 產生 .htpasswd 行（預設 apr1，隨機鹽；本工具不寫檔，輸出導向由你決定）
printf '%s\n' 'wonderland' | python3 basicauthkit.py hash alice --password-stdin
# alice:$apr1$Ab3./xYz$....

# 驗證憑證（結束碼 0=ok，1=failed，2=錯誤）
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py verify alice --file .htpasswd

# 識別/驗證雜湊格式（可傳整行 user:hash）
python3 basicauthkit.py check 'alice:$2y$12$....'
# scheme: bcrypt / valid: yes / cost: 12 / can_verify: no

# 挑戰標頭
python3 basicauthkit.py challenge api
# Basic realm="api", charset="UTF-8"
```

## API

```python
import basicauthkit as b

header = b.encode_basic("alice", "wonderland")      # 'Basic YWxpY2U6...'
user, pw = b.decode_basic(header)                    # ('alice', 'wonderland')
b.credentials_match(header, "alice", "wonderland")  # True（固定時間）
b.build_challenge("api")                             # 'Basic realm="api", charset="UTF-8"'
b.redact_authorization(header)                       # 'Basic <redacted>'（日誌安全）

line = b.generate_htpasswd_line("alice", "wonderland")          # apr1，隨機鹽
b.generate_hash("password", "sha1")                             # '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g='
b.validate_hash("$2y$12$" + "A" * 53)                           # HashInfo(scheme='bcrypt', valid=True, cost=12, can_verify=False)
b.verify_password("password", "$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")  # True
entries = b.parse_htpasswd(open(".htpasswd").read())
b.verify_credentials("alice", "wonderland", entries)            # bool
```

例外：`BasicAuthError`（格式錯誤）、`UnsupportedSchemeError`（bcrypt/SHA-crypt 的產生/驗證）。

## 方案支援矩陣

| 方案 | 識別/格式驗證 | 產生 | 驗證密碼 |
|---|---|---|---|
| `$apr1$` Apache MD5 | ✅ | ✅ | ✅ |
| `{SHA}` SHA-1（過時） | ✅ | ✅ | ✅ |
| `$1$` MD5-crypt | ✅ | ✅ | ✅ |
| `$2a$/$2b$/$2y$` bcrypt | ✅ | ❌（用 `htpasswd -B`） | ❌ |
| `$5$/$6$` SHA-crypt | ✅ | ❌ | ❌ |
| 明文 | ✅（標記不安全） | ❌ | ✅ |

## 測試

```bash
python3 -m unittest -v   # 46 個測試
```

## 授權

MIT，見 [LICENSE](LICENSE)。
