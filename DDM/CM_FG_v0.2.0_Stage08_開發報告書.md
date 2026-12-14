# Cluster Memory G–F — Stage 08 圖文開發報告書
日期：2026-12-13｜F 開發版本：v0.2.0-dev-stage8｜G 為兼容性開發整合
狀態：核心、控制面、Stage 7 並行及大容量回歸合計 15/15 PASS。非正式發佈。

## 1. 開發目的及責任
維持 G（資料供應、來源 Handle、版本與唯讀權限）和 F（座標計算、函數、持久化索引、結果驗證）獨立模組，透過 Linker 整合資料面與控制面。MainCore 保持授權、範圍及請求綁定責任。正式工程目標仍為 1 TiB 來源、500 MB/s 驗證傳輸、300 MB/s 索引建立、512 MiB 系統總 RSS；不以舊硬體降低目標。

## 2. 新架構
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 536" width="100%">
<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#64748b"/></marker></defs>
<rect width="720" height="536" rx="12" fill="#f8fafc"/>
<g stroke="#64748b" stroke-width="2" fill="none" marker-end="url(#arrow)">
<path d="M360 65V91"/><path d="M360 192V218"/><path d="M360 268V291"/><path d="M360 401V426"/><path d="M360 474V491"/>
</g>
<g fill="#dbeafe" stroke="#2563eb"><rect x="80" y="16" width="560" height="49" rx="7"/><rect x="45" y="91" width="630" height="101" rx="7"/></g>
<g fill="#bfdbfe" stroke="#2563eb"><rect x="70" y="125" width="180" height="42" rx="5"/><rect x="270" y="125" width="180" height="42" rx="5"/><rect x="470" y="125" width="180" height="42" rx="5"/></g>
<g fill="#dcfce7" stroke="#16a34a"><rect x="80" y="218" width="560" height="50" rx="7"/><rect x="80" y="426" width="560" height="48" rx="7"/></g>
<rect x="45" y="291" width="630" height="110" rx="7" fill="#ede9fe" stroke="#7c3aed"/>
<g fill="#ddd6fe" stroke="#7c3aed"><rect x="70" y="326" width="580" height="25" rx="5"/><rect x="70" y="361" width="580" height="25" rx="5"/></g>
<rect x="80" y="491" width="560" height="30" rx="6" fill="#dcfce7" stroke="#16a34a"/>
<g font-family="sans-serif" font-size="15" text-anchor="middle" fill="#172554">
<text x="360" y="38">MainCore：授權、Revision、VU</text><text x="360" y="55" font-size="12">Named Pipe 控制程序重用（可選）</text>
<text x="360" y="113">G 原生 C++20 SPSC Pipeline / 2–4 × 4 MiB</text><text x="160" y="151">ReadFile</text><text x="360" y="151">CNG SHA-256</text><text x="560" y="151">WriteFile</text>
<text x="360" y="240">Linker 繼承 Pipe Handle：二進位資料</text><text x="360" y="257" font-size="12">獨立 Header / Trailer / Error 控制幀</text>
<text x="360" y="313">F 原生 Worker Pool / 1–8 threads</text><text x="360" y="344">Borrowed 4 MiB + 3 Byte headroom</text><text x="360" y="379">Unicode aligned grid + ordered prefix reduction</text>
<text x="360" y="446">F4：獨立 SHA-256、邊界及 Revision 驗證</text><text x="360" y="463" font-size="12">256 MiB segment atomic commit</text><text x="360" y="511">SQLite 持久化索引 / 8 admission slots</text>
</g></svg>

## 3. G–F 通訊契約與優化
G2_T012 resource.stream 保持原簽名、來源範圍及 MainCore 委派規則。原生 GF DLL 僅接受已開啟來源 disk Handle 和繼承 pipe Handle，禁止把資料面目的地換成磁碟；不接收使用者任意 Handle 或路徑。G 原生環形緩衝 2–4 槽，單槽最大 4 MiB。讀取及 CNG SHA-256 由 producer 完成，輸出及授權 callback 由 caller 負責，保序並有 backpressure。既有 cm_native.dll 的磁碟複製 ABI 不被覆蓋。
F 在接收資料前先檢查 Header 的 request/trace/resource/offset/length/revision/size/engine；結束再次驗證 Trailer、引擎、長度及獨立 SHA-256。F 的 callback 為同步借用，接收 buffer 不跨 callback 保存。預留 3 Byte 可寫頭部放置上一區塊 UTF-8/16 續接；源資料本體不再於 scanner 入口完整複製。此為應用層借用，不是 OS 零複製；Pipe 及 Python I/O 仍可能複製。
CM_GF_ENGINE=auto（預設；≥1 MiB native，較小範圍 Python）、native、python；無效值拒絕，選定 native 缺 DLL 時不自動 fallback。CM_GF_CONTROL=oneshot（預設）或 pipe；僅 MainCore 控制呼叫使用現有 Named Pipe Broker，F/G 二進位作業仍 oneshot；先手動啟動 cm runtime serve，關閉後明確拒絕，不自動重送。原有 CM_TRANSPORT 保持相容。

## 4. 自身算法及負載管理
F 原生 pool ABI 1：create / scan / destroy，1–8 Worker，分段內多次 scan 重用同組 threads。工作以 Unicode scalar 起始點切分，保留 CRLF 邊界及前綴合併；每次同步返回才釋放借用資料，失敗不提交 state。Schema 2 紀錄及 Schema 1 續建格式不改。每個 64 KiB 網格一筆 32 Byte，1 TiB 理論基本索引約 512 MiB，另有 SQLite 開銷。
| 資源 | 上限或配置 |
|---|---:|
| 單來源 | 1 TiB |
| G 單次範圍 | 1 GiB |
| F 持久化提交 | 256 MiB |
| G 單通道 ring | 8–16 MiB |
| F 接收 buffer | 4 MiB + 3 Byte |
| F 原生 Worker | 1–8／建索引作業 |
| F 跨程序 index admission | 8 槽／CM_HOME |
| SQLite cache 配置 | 4 MiB／槽，合計 32 MiB |
| SQLite 主 DB cap | 2 GiB |
F public index 操作先取得 OS file lock；滿載 fail-fast RUNTIME_BUSY，退出自動釋放；不同 CM_HOME 互相獨立。SQLite cache_size 是配置預算，非 RSS 硬限制；另有頁面、journal、程序、執行緒與傳輸 buffer 開銷。G 通道數仍受現行 MainCore policy 與跨程序 slot 限制，未直接調高權限。
理論穩態吞吐受 min(R_read,R_hashG,R_pipe,R_hashF,R_scan,R_commit) 及串行授權、啟動開銷約束，非線性加速；G ring 保持有界讀取預取，F 掃描總工作 O(N)，局部理想 O(N/P)，checkpoint 合併 O(K+P)。提交後依 manifest 續建。

## 5. DDM、代碼與編譯
基準 DDM/baseline-v0.2.0-f-stage8/。
新增 G native/range_pipe.cpp、build-range-pipe.ps1、cm_gf_pipe.dll；F native/build-pool-scan.ps1、cm_f_pool_scan.dll、admission.py；tests/test_gf_stage8.py、test_gf_control.py。
修改 G native/engine.cpp、native_bridge.py、tasks/G2_T012.py、Plugin.json；F native/parallel_scan.cpp、scan.py、range_stream.py、paged.py、Plugin.json；common.py、f_limits.py。原有磁碟及 Stage 7 scan DLL 未覆蓋。回退須恢復相關原始碼及 manifest，保留來源和既有索引，不直接刪除資料。
Windows 原生編譯 exit 0：
- cm_gf_pipe.dll SHA256 d2463df4bf1f91be7b6f1b81c79dfce7043e4870ace8788e76c967f89314ef43
- cm_f_pool_scan.dll SHA256 bb7f782f2f1eba1a2b5dfdaf735d9c61191513f3c227265b3bf98793455f9e8b

## 6. 驗證結果
GF 專項 4/4 PASS，91.862 s：實體 12,584,448 Byte 文本的原生 pipe 及 Python 小範圍、正反座標、193 checkpoints（6176 Byte）、獨立 SHA-256；pool 生命週期及 borrowed buffer；8 槽跨程序滿載拒絕；原生 GF pipe 拒絕磁碟目的地。
控制面 1/1 PASS，28.797 s：MainCore PID 不變、starts=1、calls 4→62；原生 pipe 傳輸、索引建立及定位；Broker 停止後拒絕、不重送。約 2 MiB 來源，range 1.192 s、build 1.226 s（不同樣本不可直接比較速度倍率）。
Stage7 並行回歸 5/5 PASS，0.858 s：三種編碼、多 worker 確定性、邊界、配置及 Schema1 續建。
實體約 12 MiB 的 one-shot build：7.594 s；native scan 99.015 ms、5 次 pool calls、4 個 borrowed blocks、scan input copy 0 Byte；G ring 12 MiB。單次樣本 native scan 約127 MB/s，端到端 build 約1.66 MB/s，主要受一次性程序及授權固定成本影響。非正式吞吐驗收。
大容量回歸 5/5 PASS（130.532 s，exit 0）：256 MiB 實體文件、1 TiB 稀疏來源末端 1 GiB 傳輸、分段幾何、空範圍及越界、直接 G stream 未授權拒絕。強制 native 引擎。256 MiB：接收 33.60 MB/s，G producer 86.91 MB/s，G peak RSS 約35.96 MiB；1 GiB 稀疏範圍：接收 55.03 MB/s，G producer 77.70 MB/s，G peak RSS 約36.04 MiB；兩者 ring 12 MiB，F buffer 4 MiB+3 Byte，獨立 SHA-256 一致。與 Stage5 Python 1 GiB 單次樣本 67.97 MB/s 相比，本機 native 樣本較慢，不能宣稱端到端加速；主要觀察到 VU 與啟動成本仍占明顯比例。1 GiB 為稀疏來源實際傳輸，不代表 1 TiB 實體完整處理。
原始紀錄：DDM/v0.2.0-f-stage8-tests.txt、v0.2.0-f-stage8-control.txt、v0.2.0-f-stage8-parallel-regression.txt、v0.2.0-f-stage8-range-regression.txt。

## 7. 缺陷及後續
目前仍非共享記憶體、非 OS zero-copy、非 IOCP；G/F 資料 worker 仍逐次啟動，F pool 僅單建索引分段生命週期。現有 timeout/Windows 阻塞 IO 及子程序回收需進一步強化；VU 在檢查點執行，非硬即時中斷。索引仍循序跨分段建立，缺全域 RSS/CPU admission、索引 GC、持久化 F/G worker、多來源公平排程及 L2 DSL。未完整回歸整個系統，未進行 16/64 GiB 及 1 TiB 實體代表性資料驗收。原定 250/500/1000 MB/s 傳輸三級目標保持，老舊本機數據僅診斷。
下一步：原生共享記憶體與固定資源配額、持久化 F/G worker、批次定位 window 合併及公平負載；保留來源 scope、取消與完整性契約。
