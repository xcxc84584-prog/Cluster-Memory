# Cluster Memory ABC 實作規格 v1.0 / 03 B 驗證器
B1 Version、B2 Iteration、B3 Permission、B4 Absolute Whitelist、B5 Scope、B6 Decision、B7 Diagnostics。B 擁有版本與策略的邏輯狀態及決策權，持久化由 FG 透過 Linker 提供。不得讀取 C/F/G 私有 DB 或執行 CRUD 算法。

## 1. 資料版本
ResourceState=(S,F,V,I,P,valid,manifest_id,binding_token)。V 為不可混淆的已發布 revision；I 為每資源單調 u64 疊代；P 為策略世代，任何影響該資源有效權限的變更都使舊 permit 失效。初始 I=0；每次成功的內容變更 I+1，查詢、失敗、no-op 不增；回滾亦新建 I，不重用舊 revision 身份，溢出拒絕。重新命名穩定 F；路徑代換、刪除後重建為不同 F。valid=false 代表確證失效，不能用於未知歷史。向量、定位快取、索引引用須綁 V/I/binding，過期不得命中。P 可獨立更新，不因權限變更重建文本索引。B 只管理版本語義，FG 原子發布 manifest 後才對外可見，失敗不發布。

## 2. RWXD 複合語法
Permission := Clause ("+" Clause)*；Clause := [01]{4} "_" ("auto"|"allow")。
RWXD 由高到低 bit 8/4/2/1：R 讀取還原、W 新增寫入、X 執行（非 C CRUD）、D 刪除。auto=不需逐次 UI 批准；allow=有條件可批准、未取得一次性 UI 批准不得執行；0=該 clause 未授予，全部未授予即 deny。同模式 OR；不同模式遮罩重疊拒絕 POLICY_CONFLICT；正規順序 auto+allow，省略空 clause，無授予 canonical=0000_allow。例 1100_auto+0011_allow：R/W 自動，X/D 待批准。語法大小/項數有界，不接受 wildcard 或 CLI 輸入權限升級。
r=required mask, a=auto mask, h=allow mask；missing=r & ~(a|h) & 15；pending=r & h。missing!=0 DENIED；否則 pending 未全經有效批准 PENDING；其餘進入其他驗證。READ R；CREATE/INSERT W；DELETE D；UPDATE W+D，若顯示/讀取舊內容另需 R；EXECUTE X 獨立。刪除 whole resource 另需明示資源刪除權限與 scope；跨多區段全部通過才允許操作，禁止部分執行。
## 3. 絕對白名單及作用域
WL=(id,principal,S,F,anchorV,anchorI,range,auto,allow,inherit,P,valid)。穩定資源身份、受權人、範圍與原始區段身份綁定，不能只用文件名稱。whole-file 與 range 分開；range 為左閉右開五元座標及映射 reference。UI-only 絕對設定優先於一般 discretionary 設定；仍受不可覆寫的身份、session ceiling、路徑安全、資源完整性與平台 policy 約束。不允許 Agent 透過 session、CLI、環境變數或配置檔提高 ceiling 或改變白名單。重疊時採保守合成：同一 elementary range 內有絕對規則時用該規則而不回退一般 grant；多規則相交取逐 bit 最嚴（deny > allow > auto），禁止不同規則拼接成更寬權限。沒有絕對規則才使用一般策略；預設未授予即 deny。
B 只使用 C 的 SURVIVORS 身份映射，永不使用 ENVELOPE 擴張授權。全刪失效，歷史缺失拒絕；插入的新身份預設不繼承。插入是零寬 gap，不能以空範圍 vacuous true 放行；須顯式檢查 gap grant 或兩側同一授權區段內部，文件首尾須明確 edge/whole-file grant，邊界相鄰權限不得藉插入跨越。替換同時檢查被刪原區段及插入 gap；新內容 default 無繼承。只有未來使用者 UI 明確授權 inherit=true 才可依同一 grant 範圍建立新身份授權；不得跨資源、跨區段或權限提升。撤銷即 P 更新，所有舊 permit/approval fail closed；發布時重新比對 P。任一 scope 無法解析不得允許。
## 4. UI 只保留契約
B.UI.Whitelist.Create/Update/Revoke/List；B.UI.Approval.Decide；B.UI.Policy.Inspect。僅 schema、權限邊界及 stub，無 UI 畫面、無可用管理 route、無 CLI/MCP/Agent mutation 命令。管理 stub 必須返回 UI_NOT_IMPLEMENTED（不能偷偷寫入）。allow 所需新批准目前 PENDING/APPROVAL_UNAVAILABLE，不假裝已批准。專項測試用隔離 CM_HOME、fixture 注入，不成為正式管理入口。正式 UI 之後需獨立 OS principal/service ACL、可信交互與短效一次性 approval；source=UI、隱藏命令、同帳號 HMAC 不足以隔離有任意 shell 權限的 Agent。Stage8 同 OS 帳號原型不能聲稱敵對同帳號安全；真正絕對策略上線前須完成隔離驗收。既有白名單若無可信來源不得自動遷入或擴張。
## 5. 決策、Permit 與狀態
B 先驗身份與 metadata scope，再經 Linker 向 C 要求不含文本輸出的定位 plan。B 以當前實際 range/gap/operation footprint 與所有片段覆蓋判定，不用歷史座標直接授權。Permit 由 MainCore 根信任下的 B 簽發／委派，含 permit_id, operation_id, request/trace, principal/session, OP, S/F, resolved_ranges/gaps, expected V/I/P, binding, plan_digest, payload_digest, output scope, byte limit, expiry, audience=C/FG, nonce。範圍、payload、主體、版本不可轉用，有限子委派且權限不得增加。提交前 B 複驗 session/P/V/I、撤銷、manifest CAS；FG 消費一次性 commit permit。資料流每 ≤128 MiB 或目標2s 重驗，阻塞 IO 不承諾硬即時撤銷。逾期顯式重新授權，不自動續期。狀態 RECEIVED→PLANNED→DENIED/PENDING/AUTHORIZED→STAGED→COMMITTING→COMMITTED/ABORTED/UNKNOWN；UNKNOWN 查 durable operation.status，不重放。具體原子規則見05。
## 6. 精確錯誤
```json
{"status":"DENIED","code":"RANGE_PERMISSION_INSUFFICIENT","operation_id":"id","executed":false,"resource":"F3","required_mask":"0101","denied_ranges":[{"start":[450,1],"end":[501,1],"missing_mask":"0101","effective_permission":"1000_auto"}],"configuration_channel":"UI_ONLY"}
```
實際 diagnostics 包當前 V/I/P、S/F、五元座標或允許的 boundary、gap、缺少位元、pending 位元、是否為 ceiling/白名單/未知 mapping 問題；不得暴露未授權文本或隱藏文件存在。超出 metadata scope 僅通用 ACCESS_DENIED。PENDING 不執行、可查 status；UI stub 不接受批准。B 單元測試須覆蓋 81 種合法四 bit 三態、16 種 required masks、重疊/語法衝突、越界、零寬、白名單刪除/位移/碎片、新文字權限不擴張、撤銷與提交競爭、偽造/重放 permit、UI-only 隔離。