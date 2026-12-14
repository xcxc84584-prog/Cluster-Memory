# Cluster Memory ABC 實作規格 v1.0 / 02 A 探針修改器
規範草案｜A1 Parser、A2 Normalizer、A3 Target Parser、A4 Data Ref、A5 Builder、A6 Formatter
A MUST 只處理命令語義、格式與結果呈現，不驗證最終權限、修改文本或開啟存儲。透過 Linker 提交 B；不直接執行 C/FG。

## 1. 命令模型
五元座標 P=(S,F,L,W,V)：S=storage ID，F=穩定 resource ID（不是文件名稱），L/W=1-based 行及行內 Unicode scalar 座標，V=源 Revision；單資源一種 F binding，附 coordinate_version/binding_token。換行不是原 F 可定位字元；另增 boundary 座標類型，以 position=before/after、LINE_END、EOF 等明確錨點經 F 解析；空文件 EOF=0。CRLF 視一個換行，不能把 byte/surrogate/CRLF 中間當合法切點。固定字模式單獨協商，不直接套用 Unicode。
區間 R=[P_start,P_end)，起點含、終點不含；同 S/F/V/binding，非負、順序合法；多區間必須有界、排序、無重疊。文件名字可解析為 whole/start/head/range；同名歧義返回 AMBIGUOUS_RESOURCE，禁止猜測；資源 ID 優先，FG 解析 canonical relative name，禁止 path traversal。名稱查詢也須 metadata scope。單點 READ/DELETE 以一個合法 scalar 為單位；INSERT 指定 before（預設）或 after；UPDATE 單點替換一個 scalar；EOF 只作 boundary。文件 start 回傳 boundary 及完整 Byte 範圍，可選首個可定位 scalar；空文件 start=EOF，不等於 deleted NULL。
操作：CREATE（新文件）/INSERT（既有文件插入）/DELETE（區段；明確 whole-file 才是刪資源）/READ（定位或文本還原）/UPDATE（替換）；EXECUTE 非 C CRUD，另路由既有 X 操作，不由 C 解釋代碼。查詢不修改 V/I。UPDATE data_ref 空值為刪除語義須明確指定，不可歧義。空 INSERT 可回 NO_CHANGE，不增疊代。單命令單文件為 v1 強制，多文件批次為獨立命令；未來跨文件事務需單獨契約。

## 2. 正規封包
```json
{
 "contract_version":"abc-command/1",
 "operation_id":"opaque-unique-id",
 "operation":"UPDATE",
 "target":{"kind":"coordinate_range","start":{"S":"S1","F":"F3","L":20,"W":5,"V":"rev0"},"end":{"S":"S1","F":"F3","L":25,"W":8,"V":"rev0"}},
 "location_mode":"PRECISE",
 "range_policy":"ENVELOPE",
 "expected_current_revision":"rev7",
 "expected_iteration":7,
 "coordinate_version":"unicode-codepoint/1",
 "binding_token":"opaque-binding",
 "data_ref":{"id":"stream_001","bytes":32,"sha256":"64-hex","encoding":"utf8"},
 "output":{"kind":"metadata"}
}
```
例子 rev0/rev7 是示意；實作依既有 SHA256 revision 正規格式。source anchor revision 與 expected_current_revision 是不同欄位，不能以舊 V 取代當前 CAS。A 不自行產生或猜測 current revision，透過 B metadata/preflight 取得；寫入未提供預期當前版本時須 B 明確預檢後固化，不能自動追新版本重送。DIRECT=當前相同行列，不偏移；歷史 V 只作來源標籤，須有明確 current revision 且與 B 一致。PRECISE=追蹤歷史來源身份，不猜測；預設查詢 ENVELOPE（包含中間新增文本），SURVIVORS 只回存續片段；修改跨碎片 ENVELOPE/多片段需明確聲明及完整授權，禁止暗中擴張。
資料引用須綁 operation_id/identity/session、byte count、SHA256、encoding、expiry；B permit 綁 payload digest，C/FG 實收長度和 hash 不符即拒絕。新內容不規範化換行或 Unicode，除非命令明示且 B 授權後的 digest 相符。

## 3. CLI 設計（提案，非現存命令）
cm a read --coordinate "(S1,F3,20,5,V)"
cm a read --filename main.cpp --storage S1 --mode direct
cm a insert --coordinate "(S1,F3,20,5,V)" --data-ref stream_001
cm a update --range "(S1,F3,20,5,V):(S1,F3,25,8,V)" --mode precise --data-ref stream_001
cm a delete --range "...:..." --mode precise
cm a status --operation-id ID
標準入口可讀 stdin 或檔案 data_ref（輸入來源也需當前允許的路徑 scope），不可把大文本放 argv；輸出 JSON metadata、受控 text stream 或核准的導出流；錯誤走 stderr/結構化 JSON，不混入二進位 stdout。CLI 不提供 whitelist create/update/revoke、policy import、approval grant 或隱藏管理命令；只能回報權限缺口，不能代用戶設置。

## 4. 狀態與錯誤
A 僅正規化，不能自行簽 B permit。要求嚴格 type、長度、encoding、checked arithmetic、enum、重複 JSON key 檢查；未知 operation/field、不同 S/F、非法座標、混合編碼、區間重疊皆精確報錯。收到 B PENDING，A 回傳 operation_id、approval-required、必要授權區間及 UI_ONLY；不輪詢後自動執行、不轉為 auto。收到 NULL/RANGE_DELETED，READ 回 text:null；mutation 不執行且無新 V/I。INDEX_NOT_READY/MAPPING_UNAVAILABLE 不 fallback 到 direct。TIMEOUT_UNKNOWN 明確要求 status 查詢，不重放。
A6 只展示 B 允許的 metadata，不以錯誤透露未授權的文字、秘密路徑或內部憑證。UI 尚未實作時，提示「需要使用者 UI 設定／批准；目前接口保留，功能尚未開放」。READ 返回 data stream handle 前必須經 B 授權；不得從暫存片段輸出未驗證資料。
A 單元測試：所有命令型別、五元座標、文件同名、空文件/EOF、範圍及數字溢出、Unicode boundary、拒絕管理命令、stream digest、canonical digest 穩定、歷史/當前 V 分離、錯誤及 PENDING 格式；property fuzz 不得意外派送未知 operation。