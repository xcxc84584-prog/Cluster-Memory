# Cluster Memory G–F Stage 08 圖文開發報告
2026-12-13｜F v0.2.0-dev-stage8｜專項與回歸 15/15 PASS，非正式發佈。
完整報告：DDM/CM_FG_v0.2.0_Stage08_開發報告書.md（9133 Byte）；本附件因 MAP 輸入限制精簡，不覆蓋完整本地報告。

## 1. 目標與模組分工
G 負責唯讀來源、Revision、範圍與供應；F 負責計算、座標、索引、結果驗證。Linker 整合資料面；MainCore 授權、VU 與委派不變。正式工程目標：1 TiB、驗證傳輸 500 MB/s、索引 300 MB/s、總 RSS 512 MiB；老舊本機測速僅供診斷。

## 2. 架構
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 400" width="100%"><rect width="600" height="400" rx="10" fill="#f8fafc"/><g stroke="#64748b" stroke-width="2" fill="none"><path d="M300 52V74M300 150V174M300 210V235M300 310V331M300 363V378"/></g><g stroke="#2563eb" fill="#dbeafe"><rect x="50" y="12" width="500" height="40" rx="5"/><rect x="50" y="74" width="500" height="76" rx="5"/></g><g fill="#bfdbfe" stroke="#2563eb"><rect x="64" y="109" width="150" height="28" rx="4"/><rect x="225" y="109" width="150" height="28" rx="4"/><rect x="386" y="109" width="150" height="28" rx="4"/></g><rect x="50" y="174" width="500" height="36" rx="5" fill="#dcfce7" stroke="#16a34a"/><rect x="50" y="235" width="500" height="75" rx="5" fill="#ede9fe" stroke="#7c3aed"/><rect x="65" y="267" width="470" height="30" rx="4" fill="#ddd6fe" stroke="#7c3aed"/><rect x="50" y="331" width="500" height="32" rx="5" fill="#dcfce7" stroke="#16a34a"/><g text-anchor="middle" font-family="sans-serif" font-size="14" fill="#172554"><text x="300" y="36">MainCore · VU / Revision / optional persistent control</text><text x="300" y="97">G · C++20 SPSC ring / 2–4 × 4 MiB</text><text x="139" y="127">ReadFile</text><text x="300" y="127">CNG SHA-256</text><text x="461" y="127">WriteFile</text><text x="300" y="197">Linker · inherited binary pipe / separate control</text><text x="300" y="256">F · reusable 1–8 native workers</text><text x="300" y="286">Borrowed 4 MiB + 3 B · Unicode prefix reduction</text><text x="300" y="351">F4 · verification → atomic 256 MiB commit</text><text x="300" y="392">SQLite · 8 admission slots / 32 MiB cache budget</text></g></svg>

## 3. 實作
G 新增獨立原生 Pipe ABI，只接受 G 已開啟 disk source Handle 與繼承 pipe Handle；原磁碟 ABI 不覆蓋。producer 讀取與 CNG SHA256，caller 順序寫入與 VU；2–4 槽有界 backpressure。F 先核對 Header scope，再獨立 SHA256 與 Trailer 驗證，錯誤不得提交。
F 使用原生 pool，重用同一分段的執行緒；借用 4 MiB 接收 buffer 預留 3 Byte 跨區塊 UTF8/16 續接。此為 scanner 應用層零完整拷貝，不代表 OS zero-copy。Schema 2 固定 64 KiB 地址網格、Unicode 對齊與 prefix reduction 不變，Schema 1 可續建。F 跨程序 OS slot lock 拒絕超載；8 槽各配置 4 MiB SQLite cache。總配置 32 MiB 非 RSS 硬限制；G 通道數仍由原 policy 限制。
| 資源 | 規格 |
|---|---|
| 來源／G 單次範圍 | 1 TiB／1 GiB |
| F 提交分段 | 256 MiB |
| G ring | 8–16 MiB／通道 |
| F buffer | 4 MiB+3 Byte |
| F pool | 1–8 threads／分段 |
| F admission | 8 槽／CM_HOME |
| SQLite 主 DB cap | 2 GiB |
| 基礎索引 | 約 512 MiB／1 TiB |
時間複雜度總掃描 O(N)，理想局部 O(N/P)，合併 O(K+P)。整體速率受讀取、雙端 hash、Pipe、掃描、落盤與授權共同約束。
CM_GF_ENGINE=auto（預設，≥1 MiB native，小範圍 Python）/native/python；選定原生失敗不隱性 fallback。CM_GF_CONTROL=oneshot（預設）/pipe，僅 MainCore 控制請求使用既有 broker，先 cm runtime serve；停止後明確拒絕，不重放。CM_F_SCAN_WORKERS=1..8；預設依 CPU。

## 4. 變更與 DDM
新增 G native/range_pipe.cpp、build-range-pipe.ps1、cm_gf_pipe.dll；F native/build-pool-scan.ps1、cm_f_pool_scan.dll、admission.py；tests/test_gf_stage8.py、test_gf_control.py。
修改 G engine.cpp、native_bridge.py、G2_T012.py、Plugin.json；F parallel_scan.cpp、scan.py、range_stream.py、paged.py、Plugin.json；common.py、f_limits.py。
基準備份 DDM/baseline-v0.2.0-f-stage8/；回退須整組恢復原碼與 manifest，不刪除使用者索引或來源。兩 DLL 編譯 exit 0，完整 SHA256 見本地報告。

## 5. 驗收
| 套件 | 結果 |
|---|---:|
| GF 專項 | 4/4，91.862 s |
| 持久化控制面 | 1/1，28.797 s |
| Stage 7 並行回歸 | 5/5，0.858 s |
| 大容量 range 回歸 | 5/5，130.532 s |
| 合計 | 15/15 PASS |
12,584,448 Byte 實體文本完整原生傳輸及索引，193 checkpoints / 6176 Byte，正反定位一致，F 4 個 borrowed blocks、5 次 pool calls、掃描入口完整複製 0 Byte，native scan 99.015 ms、build 7.594 s。8 槽滿載拒絕，原生 GF Pipe 拒絕磁碟目的地。
控制面 MainCore starts=1、calls 4→62，PID 不變；約 2 MiB range 1.192 s、build 1.226 s；關閉 broker 正確拒絕。
| 大容量實測 | F 接收 | G producer |
|---|---:|---:|
| 256 MiB 實體 | 33.60 MB/s | 86.91 MB/s |
| 1 TiB 稀疏來源末端 1 GiB | 55.03 MB/s | 77.70 MB/s |
兩者 G ring 12 MiB、G peak RSS 約36 MiB、SHA256 一致。Stage5 Python 1 GiB 單次樣本 67.97 MB/s，本次 native 較慢；不能宣稱端到端加速。控制程序啟動與 VU 仍占明顯成本；本機不代表正式參考硬體。未驗證全量 1 TiB 實體資料。
原始證據：DDM/v0.2.0-f-stage8-tests.txt、v0.2.0-f-stage8-control.txt、v0.2.0-f-stage8-parallel-regression.txt、v0.2.0-f-stage8-range-regression.txt。

## 6. 限制與下一階段
尚未實作共享記憶體、IOCP、跨作業持久 G/F worker、全域 RSS/CPU 硬限制、索引 GC、跨分段並行、L2 DSL。VU 為檢查點，Windows 阻塞 IO 與子程序回收須強化。全系統回歸及實體 16/64 GiB、1 TiB 參考機驗收未完成；250/500/1000 MB/s 原目標保持。
下一階段：持久化 G/F worker、原生共享記憶體、批次 window 合併、公平負載與可取消作業；保留 scope、revision 與完整性驗證。
