# Cluster Memory F — Stage 07 開發報告書
日期：2026-12-13｜開發版本：v0.2.0-dev-stage7
狀態：原生專項 5/5 PASS、端到端與持久化回歸 5/5 PASS，共 10/10。非正式發佈。本驗收版取代同名初始報告中的待確認狀態。

## 1. 開發概述
以 1 TiB 存儲、500 MB/s 驗證傳輸、300 MB/s 索引建立為正式工程目標。本階段完成 C++20 原生並行掃描、前綴座標合併及可重現的 Schema 2 地址網格；保留 Schema 1 已有索引讀取與續建。老舊本機實測只作參考，不以其吞吐量降低工程目標。

## 2. 架構圖
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 420" width="100%">
<defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#64748b"/></marker></defs>
<rect width="680" height="420" rx="12" fill="#f8fafc"/>
<g stroke="#64748b" stroke-width="1.5" fill="none" marker-end="url(#a)"><path d="M340 68V92"/><path d="M340 140V158H110V180"/><path d="M340 140V180"/><path d="M340 158H570V180"/><path d="M110 226V248H340V266"/><path d="M340 226V266"/><path d="M570 226V248H340V266"/><path d="M340 316V339"/></g>
<g fill="#e0e7ff" stroke="#6366f1"><rect x="120" y="20" width="440" height="48" rx="6"/><rect x="120" y="92" width="440" height="48" rx="6"/><rect x="30" y="180" width="160" height="46" rx="6"/><rect x="260" y="180" width="160" height="46" rx="6"/><rect x="490" y="180" width="160" height="46" rx="6"/><rect x="120" y="266" width="440" height="50" rx="6"/></g>
<rect x="120" y="339" width="440" height="58" rx="6" fill="#dcfce7" stroke="#16a34a"/>
<g font-family="sans-serif" font-size="15" text-anchor="middle" fill="#172554"><text x="340" y="49">G → F / 驗證二進位區塊 4 MiB</text><text x="340" y="121">Scalar-aligned partition / Unicode 對齊</text><text x="110" y="208">Worker 1</text><text x="340" y="208">Worker 2</text><text x="570" y="208">Worker N (≤8)</text><text x="340" y="287">Prefix Reduction</text><text x="340" y="305" font-size="12">行列 / CRLF / 續接狀態</text><text x="340" y="363">Schema 2 / 64 KiB 地址網格</text><text x="340" y="383" font-size="12">256 MiB 驗證分段提交 → SQLite</text></g></svg>

## 3. 演算法與規格
將區塊切分於 64 KiB 絕對地址網格附近的合法 Unicode scalar 起始點；UTF-8 避開 continuation byte，UTF-16 避開低代理項。每個 Worker 獨立解碼，建立局部行、列、前置 CR 及 checkpoint 紀錄。按原始順序合併。若前綴末尾是 CR 且子段起始為 LF，行增量需減 1。第一行未遇換行時，局部列加前綴列減 1；有換行則採局部列。子段起點繼承前綴狀態；未完整字元最多 3 Byte 延續到下一區塊。
Schema 2 在每個 64 KiB 絕對 bucket 的第一個 scalar 起始點紀錄 (offset,line,column,prev_CR)，每筆 32 Byte；網格偏移最多 3 Byte，任意合法切分與 Worker 數量產生相同索引。查詢使用下一個 checkpoint 或 EOF 作為窗口終點，避免任意截斷 scalar 造成錯誤分類。索引基礎負擔約 512 MiB/1 TiB，含資料庫開銷另計。
| 項目 | 規格 |
|---|---|
| Worker | 1–8；預設 min(4,CPU logical count) |
| 配置 | CM_F_SCAN_WORKERS=1..8；非法配置拒絕 |
| 並行閾值 | 每 Worker 約 256 KiB，實際切分依 Unicode 與區塊大小 |
| Native ABI | 獨立 cm_f_parallel_scan.dll / ABI 1 |
| 來源容量／提交 | 1 TiB／256 MiB |
| 查詢窗口 | ≤65543 Byte |
| 複雜度 | 總掃描 O(N)，理想局部 O(N/P)，合併 O(K+P)；K 為 checkpoint 數 |
未採全域多檔並行或永久 thread pool；每次 native feed 建立短生命週期 jthread。實際速度受 CPU、記憶體、傳輸、授權及建索引開銷限制，不能假設線性加速。

## 4. 兼容與接口
CLI 保留 cm f index status/build/locate；新增回傳 index_schema、scan_workers_requested、scan_workers_peak、native_scan_ns（原生掃描計時，不等於端到端速度）。新索引採 Schema 2；若相同來源版本與 binding 已存在 Schema 1，繼續用原始 Scanner，不混用續接格式。跨硬體續建僅在來源身份、revision、binding 與持久化狀態一致時成立；目前未提供跨機器移轉或 revision 重映射機制。F–G 原有授權及獨立 SHA-256 驗證保持不變。

## 5. 變更與 DDM
新增 plugins/F/native/parallel_scan.cpp、build-parallel-scan.ps1、cm_f_parallel_scan.dll、tests/test_f_parallel.py。修改 plugins/F/scan.py、paged.py、Plugin.json、f_limits.py。舊 scan.cpp 與 cm_f_scan.dll 未覆蓋。
基準備份：DDM/baseline-v0.2.0-f-stage7/。回退時恢復修改的四個原始檔，保留使用者狀態；Schema 2 既有索引不由舊版本直接使用，不能以改 schema 方式強制共用。
原生 Windows 編譯 exit 0，SHA256: 95b46723f3bc4ea2f6fe694849dc264bbd8606312b92e517fe00ec18568233ff。

## 6. 測試
Stage 6 Windows 專項 5/5 PASS（100.194 s），實際 2,097,160 Byte 文本建索引與雙向定位，33 筆 checkpoint（1056 Byte）。
Stage 7 原生及兼容專項 5/5 PASS（0.983 s）：三種編碼、1/2/4/8 Worker 確定性、不同 chunk 與恢復狀態、獨立 Python 位置參考、CRLF Worker 邊界、非法編碼原子狀態、配置限額、Schema 1 續建與查詢。
Stage 7 整合回歸 5/5 PASS（92.039 s，exit 0）：2,097,160 Byte 文本以 Schema 2 完成索引與正反定位、續建、失效與 Unicode 測試。33 筆 checkpoint，1056 Byte；建索引 7.064 s（包含分段驗證及提交），native scan 11.8004 ms，實際 2 Worker。小檔端到端計時受一次性程序及授權固定開銷支配，不作正式吞吐驗收。
原始紀錄：DDM/v0.2.0-f-stage6-tests.txt、DDM/v0.2.0-f-stage7-tests.txt、DDM/v0.2.0-f-stage7-paged-regression.txt。
本機原生掃描單次樣本（ms，約 2.36 MB/樣本）：
| 編碼 | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---:|---:|---:|---:|
| UTF-8 | 25.845 | 12.523 | 20.109 | 81.241 |
| UTF-16 LE | 13.518 | 10.458 | 11.111 | 18.626 |
| UTF-16 BE | 11.141 | 30.100 | 22.318 | 38.857 |
UTF-8 雙 Worker 約 2.06 倍單次樣本加速；其他編碼及更高並行度不穩定。測量不含 G、Linker、SQLite 與 CLI。舊機實測只供診斷，不代表參考硬體正式驗收。

## 7. 缺陷與下一階段
目前尚無 persistent native worker、跨區塊或跨分段並行、全域 RAM admission/回收、共享記憶體資料平面、L2 DSL、完整實體 16/64 GiB 與 1 TiB 壓測，亦未完成全系統回歸。SQLite 32 MiB 為每連線快取設定，非全域限制；2 GiB 主 DB 上限不含 journal。舊版本索引保留且消耗 DB 容量。正式吞吐目標不變。
下一步：持久化 Worker 與有界全域快取、減少 ctypes 複製、原生共享記憶體傳輸、並行預讀，並在參考硬體驗收。MAP Root 圖文報告為每階段必要交付物。
