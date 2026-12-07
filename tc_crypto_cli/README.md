# tc_crypto_cli

`tcli`：tc 家族所有 crate 的命令列工具，類似 `openssl`。同時是 tc_algo 等函式庫的應用層消費者，
用來驗證它們的 API 好不好用。

## 名稱

- crate：`tc_crypto_cli`。`tc_cli`（＝`tc-cli`）、`tcli`、`tcx` 在 crates.io 都已被佔用。
- 執行檔：`tcli`，由 `[[bin]] name` 指定。crates.io 不檢查執行檔名稱；只有使用者也裝了別人的
  `tcli` crate 時，`cargo install` 會拒絕覆蓋，要加 `--force`。
- 避開的名稱：`tc`（Linux traffic control）、`tcc`（Tiny C Compiler）。

## 結構

```text
tcli <分類一> <分類二> [命令] [args] [options]
```

子命令最多三層：分類一（領域，如 `algo`）、分類二（如 `digest`）、命令（op，如 `verify`）。命令可以
省略，省略時執行該分類二的預設命令。命令之後不再有子命令，只有 args 與 options：

- args — 位置參數。目前沒有命令用到；資料一律用 options 給。
- options — 具名選項，如 `-n`、`--input-file`，順序不限。

例如：

```text
tcli algo digest -n SHA256 --input-file file          # 預設命令：hash
tcli algo digest verify -n SHA256 --input-file file --hash <hex>
tcli algo digest list
```

只有一個命令的分類二（如 `keypair`、`params`）沒有第三層。

### 分類一

每個分類一對應一個領域或 crate，看命令就知道來源：

- `tcli util` — 編碼、壓縮與其他工具（tc_encoders、tc_zlib、tc_bzip2、tc_pem）。已有。
- `tcli algo` — 以名稱呼叫 tc_algo 的演算法：digest、mac、kdf…。已有。
- `tcli x509` — 憑證與 CRL（tc_x509）。
- `tcli pkix` — 憑證路徑驗證（tc_pkix）。
- `tcli pkcs` — PKCS#8、PKCS#10、PKCS#12（tc_pkcs）。
- `tcli cms` — CMS 簽章、加密與其他內容類型（tc_cms）。
- `tcli tsp` — RFC 3161 時間戳記（tc_tsp）。
- `tcli ocsp` — OCSP 請求與回應（tc_ocsp）。
- `tcli cmp` — 憑證管理協定（tc_cmp）。
- `tcli crmf` — 憑證請求訊息（tc_crmf）。
- `tcli pgp` — OpenPGP（tc_openpgp）。
- `tcli tls` — TLS 用戶端與伺服器（tc_tls），最終目標。

除了 `util`、`algo`，其餘分類一底下的分類二都還沒定。

`algo` 底下的分類二（digest、mac、kdf…）不提到第一層：第一層已有 12 個分類一，再攤平會太多。

### `algo` 的分類二

一個 tc_algo 的 provider 一個子命令，共 14 個：

- `tcli algo digest` — 訊息摘要（`digest()`）。程式已有列出。
- `tcli algo xof` — 可延伸輸出函式，如 SHAKE（`xof()`）。
- `tcli algo mac` — MAC（`mac()`）。程式已有列出。
- `tcli algo cipher` — 串流、區塊、AEAD、IES、非對稱加密（`cipher()`）。
- `tcli algo wrap` — 金鑰包裝（`wrap()`）。
- `tcli algo keygen` — 對稱金鑰產生（`key_generator()`）。
- `tcli algo keypair` — 金鑰對產生（`key_pair_generator()`）。
- `tcli algo params` — 參數產生，如 DH 群組（`params_generator()`）。
- `tcli algo agree` — 金鑰協商（`agreement()`）。
- `tcli algo sign` — 簽章與驗章（`signer()`）。
- `tcli algo kdf` — 金鑰推導（`kdf()`）。程式已有列出。
- `tcli algo pbe` — 以密碼為基礎的加密與推導（`pbe()`）。
- `tcli algo kem` — 金鑰封裝（`kem()`）。
- `tcli algo drbg` — 確定性亂數產生器（`drbg()`）。

子命令名稱取短：多數沿用 provider 方法名稱，`keygen`、`keypair`、`params`、`agree`、`sign` 是縮短的。
每個都有 `list` 命令，其餘命令與選項待議。

程式也照這個分：每個分類一一個模組（`util.rs` + `util/`），每個分類二一個檔（`util/hex.rs`），不用 `mod.rs`。

## 參數縮寫

**規則：每個縮寫有固定的功能。** 縮寫只有一個字母（POSIX 的短選項），任何工具都不會把同一個字母
用在別的功能上。縮寫要保守地給，字母用掉就收不回來；其餘選項只有完整名稱。

所有工具共用同一套縮寫，目前只有四個：

- `-h` — `--help`，說明。
- `-v` — `--version`，版本。clap 預設是 `-V`，已改成小寫。
- `-n` — `--name`，演算法名稱，名稱、別名或 OID 皆可，例如 `-n SHA256`、`-n 2.16.840.1.101.3.4.2.1`。
  全是數字與點、且解析得出 OID 時用 OID 查（`get_by_oid`），否則用名稱查。
- `-i` — `--input`，從命令列給資料，例如 `-i abc`；`--input-file` 沒有縮寫。

## 輸入與輸出選項

每種資料都用同一組形式：`--X` 從命令列給、`--X-file` 從檔案讀寫、`--X-format` 編碼。

- `--input <text>`、`--input-file <path>`、`--input-format raw|hex|base64`（預設 `raw`）——
  要處理的資料。`--input`、`--input-file` 都省略時讀標準輸入。
- `--hash <value>`、`--hash-file <path>`、`--hash-format hex|base64|raw`（預設 `hex`）——
  `verify` 的預期值，兩種來源擇一。`raw` 只能配 `--hash-file`，命令列放不了二進位。
- `--output-file <path>`、`--output-format hex|base64|raw`（預設 `hex`）—— 省略 `--output-file`
  時寫標準輸出。`hex`、`base64` 結尾加換行。

`--input-file`、`--output-file` 是為了 Windows：PowerShell 5.1 的 `>` 會把二進位輸出轉成 UTF-16，
而 PowerShell 沒有 `<`，二進位資料只靠重導不可靠。

## 退出碼

所有工具共用：

- `0` — 成功；驗證類命令表示驗證通過。
- `1` — 驗證失敗，例如雜湊值不符。只有驗證類命令會回傳。
- `2` — 錯誤：未知的演算法名稱、讀寫檔失敗、參數格式不對等，無法得出結果。

照 `diff`、`grep`、`cmp` 的慣例：1 是「結果為否」，2 是「無法判斷」。腳本可以只看是否為 0，
也可以區分不符與出錯。

## `algo digest`

```text
tcli algo digest list [--aliases | --oids]
tcli algo digest [hash] -n SHA256 --input-file file
tcli algo digest -n SHA256 --input-file file --output-format raw --output-file file.bin
tcli algo digest verify -n SHA256 -i abc --hash <hash> [--hash-format base64]
tcli algo digest verify --hash-file file.bin --hash-format raw -n SHA256 --input-file file
```

- 命令：`hash` 可省略；`verify` 驗證；`list` 列出。
- `list` 一行一個主要名稱（如 `SHA-512/256`）；`-n` 也接受別名與 OID。
- `list --aliases`、`list --oids` 一行一組（名稱, 值），如 `SHA-256 SHA256`；有幾個別名或 OID 就幾行，
  沒有的名稱不出現。每行固定兩欄，grep 第二欄就能反查名稱。兩個旗標互斥。`mac`、`kdf` 的 `list` 相同。
- `verify` 相符時不印東西、退出碼 0；不符時在 stderr 印 `tcli: verification failed`、退出碼 1。
- 命令列的 hash 由 `--hash-format` 指定格式，不從長度猜：寫錯格式時是錯誤（2），不是不符（1）。

## `algo mac`

```text
tcli algo mac list [--aliases | --oids]
tcli algo mac [compute] -n HMAC-SHA256 --key <hex> -i abc
tcli algo mac -n HMAC-SHA256 --key-file key.bin --key-format raw --input-file file
tcli algo mac verify -n HMAC-SHA256 --key-file key.txt -i abc --tag <hex>
```

- 命令：`compute` 可省略；`verify` 驗證；`list` 列出。`mac mac` 重複，所以預設命令叫 `compute`。
- 金鑰：`--key`、`--key-file`、`--key-format`（預設 `hex`），兩種來源擇一、必填。命令列上的金鑰在
  程序列表裡看得到，建議用 `--key-file`。
- 預期值：`--tag`、`--tag-file`、`--tag-format`（預設 `hex`）。
- 預設值依資料性質：要處理的 input 預設 `raw`；key、tag、hash 這類值預設 `hex`。`drbg` 預設也輸出
  hex，所以 `drbg --output-file key.txt` 產生的金鑰可以直接給 `--key-file`。
- `verify` 用 tc_algo 的 `Mac::verify`，常數時間比對。
- 要 IV 的 MAC（GMAC 等）等 `-p` 實作後再支援；金鑰長度不對是錯誤（2）。

## `algo xof`

```text
tcli algo xof list [--aliases | --oids]
tcli algo xof [hash] -n SHAKE256 -i abc [--length 100]
tcli algo xof verify -n SHAKE256 -i abc --hash <hex>
```

- 命令與選項同 `digest`，多一個 `--length`（位元組）。
- `--length` 選填，省略時用該 XOF 的 `digest_size`（SHAKE128 32、SHAKE256 64，同 BC）。
- `verify` 沒有 `--length`：輸出長度就是預期值的長度；給了 `--length` 是用法錯誤（2）。
- 需要參數的 XOF（cSHAKE 的 N／S、TupleHash、ParallelHash、BLAKE2Xs、BLAKE3 的 key、Ascon-CXOF）
  目前只能用預設的空參數。

## `algo drbg`

```text
tcli algo drbg list [--aliases | --oids]
tcli algo drbg [generate] -n HMAC/SHA-256 --length 32
tcli algo drbg -n CTR/AES-256 --length 32 --output-format raw --output-file key.bin
```

- 命令：`generate` 可省略；`list` 列出。沒有 `verify`，也沒有 `--input`：種子由 tc_algo 從系統熵源取得。
- `--length` 是位元組數，必填：DRBG 沒有自然的長度。
- 共 17 列：SP 800-90A 的 HMAC_DRBG、Hash_DRBG 各 7 個 SHA，CTR_DRBG 只有 AES（不接 TDEA）。
  都沒有 OID，`list --oids` 輸出空白；`--oids` 仍保留，所有 `list` 用同一組選項。

## 現有命令

- `tcli util hex [-d] [-u]` — hex 編碼，`-d` 解碼，`-u` 大寫。
- `tcli util base64 [-d] [--url] [--no-pad]` — Base64，`--url` 用 RFC 4648 base64url，`--no-pad` 去掉 `=`。
- `tcli util zlib [-d] [--raw] [--level]` — zlib 壓縮，`--raw` 不加標頭與檢查碼。
- `tcli algo digest [hash|verify|list]` — 見上節。
- `tcli algo mac [compute|verify|list]` — 見上節。
- `tcli algo kdf list [--aliases | --oids]` — 列出 KDF。
- `tcli algo xof [hash|verify|list]` — 見上節。
- `tcli algo drbg [generate|list]` — 見上節。

`util` 的命令還是只讀標準輸入、寫標準輸出，`-d`、`-u` 也還沒照新的縮寫規則調整。

## 依賴

這是執行檔，不是函式庫，可以依賴第三方 crate（目前是 clap 4.6 derive，守 1.85），不受函式庫
「只依賴 tc_*」的規則限制。tc_algo 的 feature 全開（tc_algo 沒有 `full`，`Cargo.toml` 逐一列出；tc_algo 新增 feature 時要跟著加）。

## 待議

- **`util` 的選項**：`-d`、`-u` 違反「縮寫只有 `-h`、`-v`、`-n`、`-i`」；要改成完整名稱，並加上
  `--input-file`、`--output-file`。
- **演算法參數（方向已定，未實作）**：用可重複的 `--param 名稱=值`，同 OpenSSL 的 `-macopt`、
  `-pkeyopt`。值無前綴是 UTF-8 文字，`hex:`、`base64:`、`file:` 指定編碼與來源；金鑰用 `file:` 就不會
  出現在命令列。名稱錯或不適用是錯誤（2）。適用 cSHAKE 的 N／S、BLAKE3 的 key、DRBG 的 nonce、
  `mac` 的 key、`keypair` 的長度與曲線等；CLI 要逐一把字串轉成 tc_algo 的參數型別。各參數名稱待定；
  TupleHash 的多段輸入先不支援。
- **`-` 代表 stdin／stdout**：POSIX 慣例，可用在 `--input-file`、`--hash-file`、`--output-file`；
  資料與預期值不能同時取 stdin。先不做。
- **`--output-format` 與 `--hash-format`**：描述的都是雜湊值的編碼，要合併還是維持兩個。
- **驗證結果的訊息**：目前只有失敗時印一行；要不要成功也印 `OK`。
- **`util`、`algo` 以外的分類一**：各自要哪些分類二還沒定。
- **發行前**：`Cargo.toml` 的 description 還寫「front end to tc_algo」，要改成涵蓋所有分類一。
