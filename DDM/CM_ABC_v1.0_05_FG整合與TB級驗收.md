# Cluster Memory ABC 實作規格 v1.0 / 05 FG 事務與 TB 級驗收
規範草案｜基線 FG Stage 8；現有原生 Pipe、持久化控制面、F schema1/2、1 TiB 幾何與 1 GiB range 均須相容。既有 G read-only 不代表已支援 mutation。

## 1. FG 新增契約
F：resource.resolve / coordinate.boundary / extent.snapshot / extent.stage / index.stage / manifest.inspect / manifest.commit；G：resource.describe / range.stream / blob.stage / blob.seal / blob.abort / blob.read。全部經 Linker 且僅接受 MainCore/B 委派 scope。F 管邏輯 layout、不可變版本 root、origin 反向索引、B 狀態及 C 映射的存儲契約；G 管實體資料、append-only blobs、持久化及傳輸。FG 不決定 CRUD 或 permission semantics。來源分 managed（可變邏輯文件）與 external read-only（可查，不可改）；未具可驗證的 immutable base snapshot 的外部資料不得作精確歷史承諾。第一階段僅本地 managed adapter 可寫，遠端、Git、SQLite、HTTPS 等仍 read-only，新增寫 adapter 需專項協議。不可用任意外部文件原地覆寫方式冒充 COW。
每個版本 manifest=(S,F,V,I,P,root,index_root,origin_root,policy_root,blob_refs,operation_id,parentV,digest)。邏輯版本與 physical compaction generation 分離。所有 blob 先 seal（長度/hash/encoding/flush），索引和 mapping 先 stage，未發布引用不可被外部 READ。FG 透過單一權威 manifest pointer/CAS 發布，B 版本狀態及權限根同次可見；不可假設多 DB 自動原子。新增資料不覆蓋舊 blob；WAL/事務記錄及 crash-recovery 清單由 FG 保存。G 垃圾回收只清理無 manifest/lease/pinned anchor 引用且經保留策略允許的 blob，不能令有效白名單歷史失真。實體容量超額須預留寫入/compaction/日誌空間，不得先發布再報 quota。
## 2. 事件鏈及提交
A normalize→B identity/metadata permit→C locate.plan→B exact footprint authorize→C apply→F/G stage→B prepare_commit→FG commit CAS→B/A result。每步 Linker request/trace/operation 相關；先授權 metadata 再定位，C 不輸出預檢文本。簽定 plan_digest、payload_digest、S/F、V/I/P、range/gap 及 expiry；C 無法自行更改 permit。B 管理狀態但 FG 是已提交事實權威。FG commit 必須在同一序列化事務內驗證當前 manifest V/I/P 與一次性 commit permit、nonce，且與 revoke/policy 更新採同一資源 CAS/鎖順序；禁止 check-then-publish 的競爭窗口。B 權限撤銷若先於線性化點，提交失敗；若提交先成功，撤銷不追溯修改。跨資料庫實作需有明確 WAL recovery 和唯一線性化點，不能部分可見。
READ snapshot pin 版本，一致讀取；P 改變需在輸出及 checkpoint 檢查。寫作業同資源序列化提交，可平行規劃，CAS conflict 不自動 rebase；不同資源有界並行，鎖按 canonical S/F 排序。多文件原子事務未納入 v1。
operation_id+command_digest durable 冪等：同 ID 同 digest 回已有狀態，異 digest 拒絕；若 timeout unknown 查 status，禁止自動重放。staging 可恢復僅已驗證分段，最終完整提交才增 I；取消/逾期 abort 未發布工作，已提交結果不回滾。故障恢復先驗證 manifest/WAL/blob checksum；commit 後回應遺失回 COMMITTED；commit 前 crash 保持舊 root。不得重用舊 permit。
## 3. Linker 效能與隔離
控制面採既有 linker/1、MainCore HMAC/委派；新增 A/B/C persistent workers、獨立 control executors、bounded queue、deadline、cancel/status、拒絕重放與 BUSY，避免 B→C→B 同步循環。資料面重用 Stage8 raw binary pipe、借用 buffer、native pool；共享記憶體只是後續可選 transport，須有等價的能力綁定、ring seq/generation、read-only borrow、完整性及崩潰回收。控制/資料通道分離，A/B 不拷貝 bulk payload；C 只借用緩衝或傳遞經核准的 range plan。控制 frame ≤2 MiB；H/T/E ≤64 KiB；chunk≤4 MiB；每 channel ring≤16 MiB；最多8 channel aggregate≤128 MiB。G 讀寫/雜湊、F 局部 index、C 計算及 FG 提交有界重疊。Native C++20 64-bit；避免整檔讀入、每字 ID、每次完整索引重建、逐字跨 Linker、O(N) 後綴位移。批次 window coalescing 只能在已授權區間內，禁止為了預讀越權。
## 4. TB 級效能標準（目標，不是實測）
與 DDM/F-1TiB-performance-targets.json 對齊，容量 1 TiB=2^40 Byte，吞吐十進位 MB/s。
| 指標 | minimum | standard | high |
|---|---:|---:|---:|
| 完整驗證資料吞吐 MB/s | 250 | 500 | 1000 |
| 解碼索引持久化 MB/s | 150 | 300 | 600 |
| 熱一般定位 p95 ms | 1 | 0.5 | 0.1 |
| 熱精確定位 p95 ms（≤16片） | 2 | 1 | 0.5 |
| 熱批次10000定位 ms | 1000 | 500 | 200 |
| 系統並行通道目標 | 2 | 4 | 8 |
| B 熱授權 p95 ms（≤16片/規則命中） | 2 | 1 | 0.5 |
補充：冷查詢 p95≤100ms；持久化端到端熱 p95≤20ms；冷批次10k≤10s。C 局部 edit plan 熱 p95≤5ms（standard，單 splice、≤16 extent、payload≤4KiB，不含 durable commit）；正式提交 p50/p95/p99 另測，不聲稱固定時延。上述新增精確定位/B/C 指標為設計目標。熱測 resident index+required data；p95 範圍條件固定，碎片多另報成本。1 TiB 傳輸理論時間約73.3/36.7/18.3min；不代表實際 job 時間。
## 5. 容量、資源與續建
source≤1 TiB；單 transport segment≤1 GiB，256 MiB 可驗證 durable checkpoint；授權 checkpoint≤128 MiB 或目標2s，明確重新授權，不能靠自動續期；失敗目標重做≤256 MiB 已分段作業。長 job 以 operation_id 連續性/renewed scoped permit 維持，子委派有限且逐批有界，現有 F 每 parent 4 children 不足以直接套用全 TB job，須擴充安全的分段 lease/manifest 續建契約，不能解除檢查。
F 64KiB checkpoint/32B：1 TiB 約16,777,216 records /512 MiB 原始 index；正常 F index disk≤1GiB，hard main DB≤2GiB（不含 journal，額外須計），C origin/map/B policy metadata 預算獨立、隨碎片增長，不保證任意編輯史固定大小；實作須有 quota、checkpoint/compaction、anchor retention、拒絕超額。未修改的單文件可只用1 origin。全域 index cache 配置32MiB、worker RSS 128MiB target、aggregate RSS 512MiB target；包括 A/B/C/FG/Linker/MainCore/IPC 子程序實測，不把 per-connection SQLite cache 當總 RSS 硬限制。新增 admission/公平排程、CPU budget、backpressure，超額 BUSY/RESOURCE_LIMIT；配置不自動提高安全 policy。大文件不用 RAM 全載；必要時把完整輸出暫存在 G。
## 6. DDM 與驗收矩陣
每階段 backup/contract-specific CI/原生編譯/unit/property/fault integration/安全 regression/圖文報告至 MAP Root，保留 SHA256、log、版本、rollback。基準保留 FG Stage8 15/15 focused pass，不等於 ABC 已測。ABC 全系統驗收：
- 1 TiB 稀疏幾何（不算物理吞吐），256 MiB/1 GiB 實體，16/64 GiB，最後 provisioned reference hardware 的實體代表性 1 TiB 完整運行；每 profile 3 次，記 CPU/RAM/NVMe、冷熱、併發、p50/p95/p99、hash、RSS、disk。
- 正確性 100% oracle：UTF8/16、CRLF/EOF、隨機 CRUD、原始身份存續、等長替換、全刪 NULL、外部未知 MAPPING_UNAVAILABLE、舊版本拒絕；批次有序，無 silent truncation。
- 安全：UI-only stub、CLI/Agent 偽造、範圍/空 gap/多片、重疊、撤銷 race、session expire、replay、跨文件/資源、未授權錯誤無泄漏；敵對同帳號隔離未具備前不能標為絕對安全。
- 故障：各 stage kill/restart、hash mismatch、disk full、DB/pipe busy、timeout unknown、WAL recovery、同版本寫衝突、commit/permission CAS、rollback/GC 保留 anchor。
- 性能以 verified bytes/wall-clock（含 setup、授權、驗證、fsync、commit）計；另報 steady-state/native 指標，不能混稱；舊機實測僅診斷，不以其速度降低目標。局部變更不得全檔重建/搬移；以 IO byte count 與索引重建量驗證。
## 7. 實作順序與交付門檻
ABC-01：wire schemas、黑箱 manifest、A parser、B/C stub及契約測試；ABC-02：B version/iteration/permission grammar、診斷、受保護 UI stub（無 UI）；ABC-03：C locator/CRUD 純算法與 oracle；ABC-04：FG managed immutable extent + WAL/manifest、相對 F index、寫入 adapter；ABC-05：B/C 精確映射與 whitelist/permit、事務整合；ABC-06：Linker persistent control/data plane、quota/cancel/recovery；ABC-07：安全、壓力與兼容回歸；ABC-08：參考機 TB 級正式驗收。每階段完成條件為代碼、專項及必要回歸、DDM、MAP 報告；不提前宣稱已驗收。UI 畫面及可用管理/批准接口不在本輪實作範圍。