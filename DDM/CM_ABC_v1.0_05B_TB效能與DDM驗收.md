# Cluster Memory ABC 實作規格 v1.0 / 05B TB 級效能與 DDM 驗收
承接 05A FG 事務及 Linker 契約；與本地完整 05 合併閱讀。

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