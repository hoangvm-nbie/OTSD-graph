# Báo cáo khảo sát & Lộ trình — Chuỗi sự kiện tấn công (Attack Chain / Kill Chain)

> [!NOTE]
> - **Thời điểm khảo sát:** `07/12/2026 21:40` (giờ Việt Nam).
> - **Nguồn:** máy lab `10.30.20.25`, gồm OpenSearch `wazuh-alerts-4.x-*`, `wazuh-archives-4.x-*` và Wazuh API `4.14.9`.
> - **Cách làm:** **chỉ đọc** (`_search`, `_count`, `_mapping`, `GET`); không ghi hay sửa gì trên `.25`.
> - **Script và dữ liệu thô:**
>   - [survey_killchain.py](file:///C:/Users/ad/.gemini/antigravity/brain/65d8c611-c558-4cb7-9b50-66965ba0714d/scratch/survey_killchain.py) → [survey_killchain.json](file:///C:/Users/ad/.gemini/antigravity/brain/65d8c611-c558-4cb7-9b50-66965ba0714d/scratch/survey_killchain.json)
>   - [survey_killchain_candidates.py](file:///C:/Users/ad/.gemini/antigravity/brain/65d8c611-c558-4cb7-9b50-66965ba0714d/scratch/survey_killchain_candidates.py) → [survey_killchain_candidates.json](file:///C:/Users/ad/.gemini/antigravity/brain/65d8c611-c558-4cb7-9b50-66965ba0714d/scratch/survey_killchain_candidates.json)

---

## 0. Tóm tắt

**Kết luận chính:**
- Trường dữ liệu trên `.25` **đủ nhất quán để xây bộ nối chuỗi**: mọi trường IP, rule và MITRE đều là `keyword`, `rule.level` là `long`, `timestamp` là `date`.
- Tuy nhiên dữ liệu hiện có **chưa đủ để minh họa một chuỗi tấn công OT nhiều bước thật**:
  - Không có cảnh báo quét mạng.
  - Không có lưu lượng tới cổng OT.
  - IDS chỉ có chữ ký thử nghiệm.
  - Không có thiết bị nào vừa bị tấn công rồi lại tấn công tiếp sang máy khác (pivot).
  - Cảnh báo mức cao nhất trong toàn bộ dữ liệu lại là báo nhầm.
- Vì vậy GĐ5 cần làm song song 2 việc:
  1. **Tạo dữ liệu tấn công có đáp án trong lab riêng.**
  2. **Xây bộ nối chuỗi theo quy tắc**, có bảng ánh xạ giai đoạn riêng, các bộ dò dẫn xuất và lớp lọc nhiễu.

| # | Phát hiện | Số liệu thật trên `.25` | Hệ quả cho thiết kế |
| :-: | :--- | :--- | :--- |
| 1 | Cảnh báo ít và phần lớn là kiểm tra cấu hình | `3.934` alert trong 48 ngày (~82/ngày); `rootcheck` chiếm `2.528` (64,3%) | Phải lọc theo nhóm rule trước khi nối chuỗi |
| 2 | Độ phủ MITRE thấp | `405/3.934` alert (10,3%) có `rule.mitre.*`; ruleset có `1.065/4.540` rule (23,5%) gắn MITRE | Không thể chỉ dựa vào MITRE có sẵn → cần bảng ánh xạ riêng |
| 3 | Chỉ có MITRE Enterprise, không có ICS | CSDL MITRE của Wazuh có `14` tactic và `750` technique (Enterprise); `0` rule ICS | Phải tự thêm ánh xạ ATT&CK for ICS (`T08xx`) |
| 4 | Một rule bị gán nhiều tactic | Rule `5715` (SSH đăng nhập thành công) gán 5 tactic; `100500` gán 4 tactic | Cần chọn một **giai đoạn chính** cho mỗi sự kiện |
| 5 | 8/14 tactic có xuất hiện | Thiếu Reconnaissance, Execution, Collection, C2, Exfiltration, Resource Development | Các bước "quét" và "đẩy dữ liệu ra" phải dò từ log thô |
| 6 | IDS Suricata mới chỉ là dữ liệu thử | `80` alert, đều là chữ ký tự viết `OTSA-IDS-*` / `OTSA-SEV-*`, chỉ trong `25–28/10`; `0` chữ ký Modbus/DNP3/S7/SCAN/EXPLOIT; `0` metadata MITRE | Cần bật bộ luật ET Open, bộ phân tích Modbus và luật ICS riêng |
| 7 | Log tường lửa chỉ thấy phía WAN/quản trị | 7 ngày gần nhất: `6.441` sự kiện `pf`, 100% trên `vmx0`, 98% UDP; `0` sự kiện tới cổng OT (502/102/20000/44818/47808/2404/4840/1911) | Chưa thấy lưu lượng LAN/OT → lab phải bật log trên giao diện LAN |
| 8 | Cảnh báo cao nhất là báo nhầm | Rule `87702` (level 10, gán T1110): `37/40` lần do gói DHCP `0.0.0.0:68 → 255.255.255.255:67` | Bắt buộc có danh sách bỏ qua hạ tầng (allowlist) |
| 9 | Không có pivot | `0` máy vừa là nạn nhân vừa là nguồn tấn công trong log pf/sshd | Cần kịch bản lab có di chuyển ngang để kiểm chứng |
| 10 | Có một chuỗi ứng viên nhưng nhiều khả năng hợp lệ | `30.1.1.40`, ngày `01/12` lúc `15:20–15:42`: đăng nhập WebGUI sai → đúng xen kẽ → SSH đúng → SSH sai → SSH đúng, cùng `146` request API khi chưa có phiên | Theo quy tắc thuần thì đây là chuỗi 3–4 bước, nhưng nhiều khả năng là quản trị/kiểm thử của nhóm → cần ngữ cảnh: subnet quản trị, khung giờ bảo trì, phản hồi của kỹ sư |
| 11 | Cụm OpenSearch không có plugin Security Analytics | Có `alerting`, `anomaly-detection`, `ml`, `sql` (PPL), `job-scheduler`; **không có** `security-analytics` (bộ correlation có sẵn của OpenSearch) | Tự xây bộ nối chuỗi trong plugin `otsd-graph` |
| 12 | Không có agent trên PLC/HMI | 6 agent: manager + 5 OTSA (FreeBSD/BSD); `OTSA.internal` đang `disconnected` | Thiết bị OT chỉ nhìn thấy qua log mạng của OTSA |

---

## 1. Phạm vi & phương pháp

- **Câu hỏi khảo sát:**
  1. Đã có những tín hiệu nào cho từng giai đoạn tấn công?
  2. Độ phủ MITRE đến đâu?
  3. IDS và tường lửa có đủ để dò quét mạng và hoạt động OT không?
  4. Đã có chuỗi nào trong dữ liệu thật chưa?
  5. Hạ tầng có sẵn công cụ correlation không?
- **Truy vấn đã chạy:**
  - Tổng quan index.
  - Aggregation `rule.mitre.*`, `rule.id`, `rule.groups`.
  - Suricata: `data.event_type`, `data.alert.*`, tìm chữ ký theo từ khóa ICS.
  - `pf` trong 7 ngày: số cổng và số máy khác nhau theo từng IP nguồn, kèm cửa sổ 5 phút để dò quét.
  - Đếm theo các rule xác thực / dò mật khẩu.
  - Giao nhau giữa tập nguồn và tập đích (dò pivot).
  - `_mapping`.
  - Wazuh API: toàn bộ `4.542` rule, decoder, agent, CSDL MITRE.
- **Giới hạn:**
  - `.25` là lab, không phải môi trường sản xuất OT thật, nên số liệu phản ánh **hoạt động lab**.
  - Khảo sát chưa bao gồm log syslog thô ngoài OpenSearch.

---

## 2. Kết quả khảo sát chi tiết

### 2.1. Tổng quan dữ liệu

| Index | Tổng tài liệu | Khoảng thời gian | Thành phần chính |
| :--- | :---: | :--- | :--- |
| `wazuh-alerts-4.x-*` | **`3.934`** | `21/10 → 07/12/2026` (48 ngày có dữ liệu) | `rootcheck` 2.528 · `ossec` 396 · `sca` 370 · `solaris_bsm`/OTSA 227 · `sshd` 142 · Suricata 80 · `syscheck` 68 · `pf` 40 |
| `wazuh-archives-4.x-*` | **`8.645.229`** | `25/10 → 07/12/2026` (~221.000/ngày) | `otsd-telemetry.json` 7.913.596 (91,5%) · `syscollector` 451.224 · `opnsense_syslog` 196.117 · `pf` 32.271 |

- Cảnh báo theo mức: level 3 = `3.456`, 4 = `207`, 5 = `57`, 7 = `164`, 8 = `10`, 10 = `40`. **Không có cảnh báo nào ≥ 11.**
- Nhóm cảnh báo có ý nghĩa mạng hoặc xác thực (`otsa`, `sshd`, `pf`, `suricata`) chỉ khoảng **`545` (13,9%)**.

### 2.2. Độ phủ MITRE ATT&CK

| Tactic xuất hiện trong alert | Số alert |
| :--- | :---: |
| Defense Evasion | 266 |
| Initial Access / Persistence / Privilege Escalation | 172 mỗi loại (cùng rule) |
| Lateral Movement | 140 |
| Credential Access | 74 |
| Impact | 65 |
| Discovery | 10 |
| *Reconnaissance, Execution, Collection, C2, Exfiltration, Resource Development* | **0** |

Các rule có gắn MITRE thực sự xuất hiện:

| Rule | Mô tả | Số lần | MITRE | Nhận xét khi nối chuỗi |
| :--- | :--- | :---: | :--- | :--- |
| `5715` | sshd đăng nhập thành công | 134 | T1021, T1078 (5 tactic) | Phần lớn là quản trị hợp lệ; chỉ đáng ngờ khi **đứng sau chuỗi đăng nhập sai** |
| `550` | Checksum file thay đổi | 65 | T1565.001 | Sự kiện trên máy (không có IP nguồn) → gắn theo máy bị tác động |
| `504` / `506` | Agent mất kết nối / dừng | 53 / 41 | T1562.001 | Có thể là vận hành bình thường **hoặc** kẻ tấn công tắt agent → cần ngữ cảnh |
| `87702` | Nhiều lần bị tường lửa chặn từ cùng nguồn | 40 | T1110 | **Báo nhầm do DHCP**; ánh xạ T1110 (dò mật khẩu) cũng không đúng bản chất |
| `100500` / `100505` | Đăng nhập WebGUI OTSA thành công | 15 / 23 | T1078 | Rule tự viết của nhóm, có gắn MITRE |
| `100501` / `100506` | Đăng nhập WebGUI OTSA thất bại | 7 / 11 | T1110 | Tín hiệu bước "truy cập ban đầu" |
| `5104` | Card mạng vào chế độ promiscuous | 10 | T1040 | Nghe lén / trinh sát |
| `5760` / `5710` | SSH đăng nhập sai / user không tồn tại | 4 / 2 | T1110.001, T1021.004 | Tín hiệu dò mật khẩu |

- **Ruleset:** `1.065/4.540` rule đang bật có MITRE, thuộc `169` technique (nhiều nhất là T1484, T1110, T1078, T1499).
- **Rule tự viết:** `30` rule (`local_rules.xml` và `otsa_rules.xml`); `9` rule có MITRE (T1078, T1110, T1136).
- Các rule dò mật khẩu theo tần suất **chưa từng kích hoạt**: `5712`, `5720`, `5763`, `100508`, `100509` đều bằng `0`.

### 2.3. IDS Suricata

- **Đã có:**
  - `80` alert (index alerts) và `39` alert (archives).
  - Tất cả đều là chữ ký tự viết để thử nghiệm (`OTSA-IDS-GEN`, `OTSA-IDSX-23xx`, `OTSA-SEV-1..5`), từ **1 nguồn duy nhất** (`10.0.2.15`), chỉ trong `25–28/10/2026`.
- **Chưa có:**
  - Bộ luật ET Open hay luật quét (`ET SCAN`).
  - Metadata `mitre_*`.
  - Chữ ký giao thức OT (Modbus, DNP3, S7, ENIP, BACnet, IEC 104 đều bằng `0`).
  - `app_proto` gần như trống (chỉ 2 bản ghi `tls`).
- **Rule Wazuh `86601`** (Suricata alert) chỉ có level `3` và không gắn MITRE. Vì vậy mọi cảnh báo IDS hiện đang mang **mức thấp và không có giai đoạn**.

### 2.4. Tường lửa `pf` (archives, 7 ngày gần nhất)

- **Tổng quan:** `6.441` sự kiện; `block` 3.362 / `pass` 3.071; UDP 98%; 100% trên `vmx0`.
- **Dò quét theo cửa sổ 5 phút:**
  - Số cổng khác nhau từ một nguồn tối đa chỉ **`2`**, tức không có quét dọc theo cổng.
  - `10.30.20.35` (otsa-sa01) chạm tới tối đa `53` máy khác nhau trong 5 phút (74 cửa sổ có ≥ 10 máy) nhưng chỉ qua **≤ 3 cổng**. Đây là lưu lượng dịch vụ định kỳ, và **sẽ bị bộ dò quét ngang ngây thơ báo nhầm** nếu không có danh sách bỏ qua.
- **Cổng OT** (502, 102, 20000, 44818, 47808, 2404, 4840, 1911): **`0` sự kiện từ trước tới nay**.

### 2.5. Chuỗi ứng viên trong dữ liệu thật

| Nguồn | Mục tiêu | Rule theo thứ tự xuất hiện | Số tactic | Đánh giá |
| :--- | :--- | :--- | :---: | :--- |
| `30.1.1.40` | otsa-sa01 | `100500/100505` đăng nhập → `100503` ×146 gọi API khi chưa có phiên → `5715` SSH → `100501/100506/100507` đăng nhập sai → `5760` SSH sai → `5715` | 6 | Có cấu trúc giống **Credential Access → Valid Accounts → Remote Services**. Hoạt động dồn vào `15:00` và `20:00`. Nhiều khả năng là thao tác quản trị/kiểm thử của nhóm (**cần xác nhận**) |
| `30.1.1.25` | otsa-sa01 | `5715` ×100 (30/11 lúc 00:39–02:41 giờ VN) → `100503` → `100500` | 5 | 100 lần SSH thành công lúc nửa đêm: đáng chú ý theo khung giờ, nhưng có thể là script tự động |
| `10.0.2.2` | otsa-lab56 | `5715` ×17 | 5 | Máy chủ NAT của Vagrant → hạ tầng lab |

Chi tiết thời gian của `30.1.1.40` ngày `01/12`:
```text
08:24:33Z 100500 login OK → 08:24:51Z 100501 login FAIL ×2 → 08:25:01Z 100500 login OK
08:31:53Z 5715 SSH OK ×3 → 08:41:49Z 100501 login FAIL → 08:41:55Z 100500 login OK
08:42:13Z 5760 SSH FAIL ×2 → 08:42:21Z 5715 SSH OK
```

> [!IMPORTANT]
> Đây là bằng chứng rằng **nối chuỗi chỉ bằng quy tắc sẽ dễ báo nhầm** với hoạt động quản trị hợp lệ. Thiết kế phải có:
> 1. Danh sách subnet/máy quản trị (giảm trọng số, **không bỏ hẳn**).
> 2. Khung giờ bảo trì.
> 3. Nút "Xác nhận / Báo nhầm" cho kỹ sư để cập nhật danh sách bỏ qua.

### 2.6. Hạ tầng & ánh xạ trường

- Mọi trường dùng để nối chuỗi đều là `keyword` (`rule.mitre.*`, `rule.id`, `rule.groups`, `data.srcip`, `data.dstip`, `data.src_ip`, `data.dest_ip`, `data.dstport`, `data.dest_port`, `data.alert.*`). Vì vậy dùng trực tiếp `terms` được.
- Vẫn **không lọc theo CIDR trực tiếp được**; dùng lại `cidrToClauses` của GĐ2.
- Log trên máy (sshd, WebGUI OTSA) **thường thiếu IP đích**, nên mục tiêu phải lấy từ `agent.ip` / `agent.name`, giống quy tắc `dstIpFallback` của GĐ1.
- Plugin OpenSearch có sẵn: `alerting`, `anomaly-detection`, `ml`, `sql`/PPL, `job-scheduler`, `notifications`. **Không có** `security-analytics`.

---

## 3. Khoảng trống dữ liệu theo từng giai đoạn

| Giai đoạn đề xuất | Tín hiệu cần có | Hiện trạng trên `.25` | Cách bù |
| :--- | :--- | :---: | :--- |
| **S1 Trinh sát** | Quét cổng/máy, nghe lén, dò API | 🟡 Một phần (`5104`, `100503`) | Bộ dò quét dọc/ngang từ `pf` và Suricata flow; bật `ET SCAN` |
| **S2 Truy cập ban đầu** | Dò mật khẩu, đăng nhập sai rồi đúng, khai thác | 🟢 Có (`100501/100506`, `5760`, `5710`, `5715`) | Bộ dò "đăng nhập sai liên tiếp rồi thành công"; `ET EXPLOIT` |
| **S3 Chiếm giữ & né tránh** | Đổi cấu hình, tạo user, tắt agent hoặc IDS, đổi file | 🟢 Có (`100510`, `100511`, `504/506`, `550/554`) | Gắn theo máy bị tác động trong cửa sổ thời gian |
| **S4 Di chuyển ngang** | Máy bị chiếm kết nối sang máy khác, đi xuyên tầng Purdue | 🔴 Không (0 pivot, không có log LAN) | Bật log `pf` phía LAN; bộ dò "lần đầu nói chuyện xuyên vùng" |
| **S5 Điều khiển & đẩy dữ liệu ra** | Kết nối ra ngoài bất thường, C2 | 🔴 Không | Bộ dò kết nối ra ngoài từ L1–L3; `ET TROJAN/POLICY` |
| **S6 Tác động OT** | Lệnh ghi Modbus/S7 lạ, đổi tham số, DoS thiết bị | 🔴 Không (0 lưu lượng cổng OT) | Bật bộ phân tích Modbus của Suricata + luật function code ghi (5/6/15/16) từ máy không phải HMI |

---

## 4. Kiến trúc đề xuất

### 4.1. Mô hình 6 giai đoạn hiển thị

Mô hình này ánh xạ từ ATT&CK Enterprise, ATT&CK for ICS và ICS Cyber Kill Chain của SANS, và khớp với ví dụ của thầy (*quét mạng → quét lỗ hổng → khai thác → traffic bất thường ra ngoài*).

| Giai đoạn | Tactic Enterprise | Technique ICS (ví dụ, cần đối chiếu bản ATT&CK for ICS hiện hành) | Ví dụ của thầy |
| :--- | :--- | :--- | :--- |
| **S1 Trinh sát** | Reconnaissance, Discovery | T0846 Remote System Discovery, T0840 Network Connection Enumeration, T0842 Network Sniffing, T0888 Remote System Information Discovery | Quét mạng, quét lỗ hổng |
| **S2 Truy cập ban đầu** | Initial Access, Credential Access | T0859 Valid Accounts, T0866 Exploitation of Remote Services, T0822 External Remote Services, T0883 Internet Accessible Device | Khai thác (exploit) |
| **S3 Chiếm giữ & né tránh** | Execution, Persistence, Privilege Escalation, Defense Evasion | T0878 Alarm Suppression, T0872 Indicator Removal on Host | — |
| **S4 Di chuyển ngang** | Lateral Movement | T0886 Remote Services, T0867 Lateral Tool Transfer | — |
| **S5 Điều khiển & đẩy dữ liệu ra** | Collection, Command and Control, Exfiltration | T0869 Standard Application Layer Protocol, T0884 Connection Proxy | Traffic bất thường ra ngoài |
| **S6 Tác động OT** | Impact, Inhibit Response Function, Impair Process Control | T0855 Unauthorized Command Message, T0836 Modify Parameter, T0814 Denial of Service | — |

**Bảng ánh xạ `stage_map.json`** (có schema và kiểm tra bằng Ajv như `config.json`). Thứ tự ưu tiên khi gán giai đoạn:
1. Theo `rule.id` (giai đoạn chính + technique ICS).
2. Theo `data.alert.signature_id` / `category` của Suricata.
3. Theo **tactic có thứ tự giai đoạn sớm nhất** trong `rule.mitre.tactic` (giải quyết rule gắn nhiều tactic).
4. Theo `rule.groups` (`authentication_failed` → S2, `config_changed` → S3…).
5. Không khớp gì → `null` (không đưa vào chuỗi).

Bản nháp từ rule thật:

| Rule | Giai đoạn chính | Ghi chú |
| :--- | :---: | :--- |
| `100503` | S1 | Dò API khi chưa có phiên |
| `5104` | S1 | Nghe lén |
| `87702` | S1 | Chỉ khi nguồn không nằm trong danh sách bỏ qua (loại `0.0.0.0` / DHCP) |
| `100501`, `100506`, `5760`, `5710` | S2 | Đăng nhập sai |
| `100500`, `100505`, `5715` | S2 | Đăng nhập đúng; **tăng điểm** nếu đứng sau ≥ N lần sai |
| `100510`, `100511`, `554`, `550` | S3 | Đổi cấu hình, tạo user, thay đổi file |
| `504`, `506` | S3 | Ngoài khung bảo trì |

### 4.2. Luồng xử lý

```mermaid
flowchart LR
    A["wazuh-alerts / archives (OpenSearch)"] --> N["Chuẩn hóa sự kiện: actor, target, time, rule, level"]
    W["AlertBus (Webhook GĐ4)"] --> N
    A --> D["Bộ dò dẫn xuất D1–D7 (aggregation)"]
    D --> N
    N --> M["Gán giai đoạn (stage_map.json)"]
    M --> C["Nối chuỗi (union-find + cửa sổ thời gian)"]
    C --> S["Chấm điểm và phân loại"]
    S --> API["API /chains, /chains/:id, SSE chain_update"]
    API --> UI["UI: danh sách, dòng thời gian, phủ lên đồ thị Purdue"]
    UI -->|"Xác nhận / Báo nhầm"| L["Danh sách bỏ qua / quản trị"]
    L --> C
```

Các thành phần dùng lại từ GĐ1–4: `nat_resolver` (lấy IP thật sau NAT), `purdueLevel` (xác định có đi xuống tầng thấp hơn không), `AlertBus` + SSE, `cidrToClauses`, `wazuh_client`.

### 4.3. Bộ dò dẫn xuất

Đây là các sự kiện tự sinh vì hiện chưa có rule Wazuh tương ứng.

| Mã | Mô tả | Ngưỡng ban đầu (cấu hình được) | Giai đoạn |
| :-: | :--- | :--- | :---: |
| D1 | Quét dọc: 1 nguồn → 1 đích, nhiều cổng | ≥ 20 cổng khác nhau trong 5 phút | S1 |
| D2 | Quét ngang: 1 nguồn → nhiều đích, cùng cổng | ≥ 10 đích trong 5 phút; **bỏ qua** OTSA và dịch vụ đã biết (theo khảo sát `10.30.20.35`), địa chỉ broadcast | S1 |
| D3 | Dò mật khẩu dồn dập | ≥ 5 lần sai trong 2 phút, cùng nguồn → cùng mục tiêu | S2 |
| D4 | Lần đầu xuất hiện máy nói chuyện cổng OT | Nguồn chưa có trong danh sách HMI → cổng 502/102/20000/44818/47808/2404/4840 | S4/S6 |
| D5 | Lệnh ghi Modbus từ máy không phải HMI | Function code 5/6/15/16 (Suricata `modbus`) | S6 |
| D6 | Nhảy xuyên tầng Purdue | Kết nối lần đầu đi xuống ≥ 2 tầng (ví dụ L4 → L1) | S4 |
| D7 | Kết nối ra ngoài bất thường | Nguồn L1–L3 → IP ngoài không có trong danh sách cho phép | S5 |

### 4.4. Thuật toán nối chuỗi

Mỗi sự kiện có `actor` (IP nguồn sau NAT), `target` (IP đích, nếu thiếu thì lấy `agent.ip`), `ts`, `stage`.

1. **Cùng kẻ tấn công:** gộp vào chuỗi C nếu `actor ∈ actors(C)` và `ts − last(C) ≤ Δgap` (mặc định 30 phút).
2. **Pivot (nạn nhân thành nguồn):** gộp nếu `actor ∈ targets(C)` và `ts − lần đầu máy đó bị đánh ∈ [0, Δpivot]` (mặc định 2 giờ). Đây là cạnh đánh dấu **S4**.
3. **Sự kiện trên máy không có IP nguồn** (`504/506/550/100510`): gộp nếu `target ∈ targets(C)` và `ts − last(C) ≤ Δhost` (mặc định 30 phút).
4. **Tách và giới hạn:** tách chuỗi khi im lặng quá `Δgap`; độ dài chuỗi tối đa 24 giờ; tối đa 5.000 sự kiện mỗi chuỗi (giữ mẫu đại diện).
5. **Cài đặt:** union-find trên sự kiện đã sắp theo thời gian, độ phức tạp `O(n log n)`. Bản realtime giữ trạng thái chuỗi trong cửa sổ trượt ở RAM.

### 4.5. Chấm điểm (giải thích được, trọng số cấu hình được)

$$
R = \sum_{s \in S(C)} w_s \;+\; 3\cdot\mathbb{1}[\text{giai đoạn tăng dần}] \;+\; 3\cdot\mathbb{1}[\text{đi xuống tầng Purdue}] \;+\; 2\cdot\mathbb{1}[\text{sai rồi đúng}]
$$

- **Trọng số giai đoạn:** `w = {S1:1, S2:2, S3:3, S4:4, S5:4, S6:5}`.
- **Nhân hệ số `0,5`** nếu toàn bộ actor thuộc danh sách quản trị hoặc diễn ra trong khung bảo trì.
- **Phân loại:** `R ≥ 12` Nghiêm trọng · `8–11` Cao · `4–7` Trung bình · `< 4` Thấp. Chỉ những chuỗi có **≥ 2 giai đoạn khác nhau** mới được nâng thành "chuỗi tấn công"; còn lại là cảnh báo lẻ.
- **Ví dụ:** chuỗi `30.1.1.40` gồm S1 + S2 + sai-rồi-đúng = 1 + 2 + 2 = 5 → Trung bình; nếu thuộc subnet quản trị thì × 0,5 = 2,5 → Thấp. Kết quả này đúng như kỳ vọng.

### 4.6. Hợp đồng API

```json
GET /api/otsd_graph/chains?from=now-24h&to=now&minStages=2
{
  "chains": [{
    "id": "c-20261201-0824-30.1.1.40",
    "risk": { "score": 5, "class": "medium", "factors": ["S1","S2","fail_then_success"] },
    "stages": ["S1","S2"],
    "actors": ["30.1.1.40"], "targets": [{ "ip": "10.30.20.35", "name": "otsa-sa01", "purdueLevel": 3.5 }],
    "start": "2026-12-01T08:24:33Z", "end": "2026-12-01T08:42:21Z",
    "eventCount": 182, "ruleIds": ["100500","100501","5715","5760","100503"],
    "techniques": ["T1078","T1110","T1021"], "icsTechniques": ["T0859"],
    "allowlisted": false
  }],
  "meta": { "queryTimeMs": 0, "events": 0, "detectorsMs": {} }
}
GET /api/otsd_graph/chains/:id   → danh sách sự kiện có thứ tự + cạnh pivot + liên kết tới Discover
SSE  event: chain_update          → { id, risk, stages, end, eventCount } (gộp 1 giây như alert_batch)
```

### 4.7. Giao diện (3 khung liên kết)

```text
┌ Chuỗi tấn công (24h) ───────────┬ Dòng thời gian ──────────────────────────────┐
│ ● Nghiêm trọng  c-…-10.0.9.7    │ S6 Tác động OT        ·            ◆         │
│   [S1■S2■S3■S4■S5□S6■] R=17     │ S5 Ra ngoài                                  │
│ ● Trung bình   c-…-30.1.1.40    │ S4 Di chuyển ngang          ◆──◆            │
│   [S1■S2■S3□S4□S5□S6□] R=5      │ S3 Chiếm giữ          ◆                      │
│   (quản trị) [Xác nhận][Báo nhầm]│ S2 Truy cập     ◆◆◆◆─◆                       │
│                                  │ S1 Trinh sát ◆◆◆                             │
│                                  │            08:20   08:30   08:40   08:50     │
├──────────────────────────────────┴──────────────────────────────────────────────┤
│ Đồ thị kết nối (bố cục Purdue): đường đi được tô sáng, cạnh đánh số ①→②→③     │
│ L4  [Attacker 10.0.9.7] ─①→ L3.5 [otsa-sa01] ─②→ L2 [HMI] ─③(Modbus write)→ L1 │
└────────────────────────────────────────────────────────────────────────────────┘
```

- Dòng thời gian dùng `@elastic/charts` (có sẵn trong OSD); đồ thị dùng lại Cytoscape và bố cục Purdue của GĐ3.
- Bấm một chấm trên dòng thời gian thì đồ thị và bảng bằng chứng sẽ nhảy tới sự kiện đó.
- Nút **Xác nhận / Báo nhầm** ghi vào danh sách bỏ qua (local), dùng làm dữ liệu đánh giá.

---

## 5. Tạo dữ liệu tấn công có đáp án & đánh giá

> [!CAUTION]
> Chỉ chạy kịch bản tấn công trong **lab Vagrant riêng, cô lập**. Không chạy nhắm vào `.25` hay các OTSA đang dùng chung.

**Lab đề xuất:**
- VM kẻ tấn công (Kali/Ubuntu, có `nmap`, `hydra`, `pymodbus`).
- VM HMI (Linux, cài Wazuh agent).
- PLC giả lập (`pymodbus` server cổng 502) đặt sau OTSA (OPNsense có Suricata, **bật log `pf` trên giao diện LAN**, bật bộ phân tích Modbus, nạp ET Open và luật ICS tự viết).
- Wazuh manager local và OSD dev.

| Kịch bản | Các bước (đáp án) | Giai đoạn kỳ vọng | Mục đích |
| :-: | :--- | :--- | :--- |
| **KB1 IT → OT kinh điển** | `nmap -sn` quét subnet → `nmap -sV --script vuln` vào HMI → `hydra` SSH → SSH thành công → từ HMI ghi Modbus FC6/FC16 vào PLC → `curl` ra IP ngoài | S1 → S2 → S4 → S6 → S5 | Chuỗi đầy đủ có pivot và đi xuống tầng Purdue |
| **KB2 Chiếm OTSA** | Dò mật khẩu WebGUI → đăng nhập → đổi cấu hình hoặc tạo user (`100511`) → dừng agent (`506`) | S2 → S3 | Dùng đúng rule thật đang có |
| **KB3 Quản trị hợp lệ (đối chứng âm)** | Admin đăng nhập, đổi cấu hình trong khung bảo trì, từ subnet quản trị | S2 → S3 (đã giảm trọng số) | Đo báo nhầm, kỳ vọng mức Thấp |
| **KB4 Nền nhiễu và bão cảnh báo** | DHCP, NTP, DNS định kỳ + 1.000 alert ngẫu nhiên (dùng lại `stress-test-alerts.js`) | Không có chuỗi | Đo báo nhầm và hiệu năng |
| **KB5 Hai cuộc tấn công đan xen** | KB1 và KB2 chạy chồng thời gian, khác kẻ tấn công | 2 chuỗi tách biệt | Đo gộp nhầm |

**Chỉ số đánh giá** (mục tiêu ban đầu, cần chốt với thầy):

| Chỉ số | Định nghĩa | Mục tiêu |
| :--- | :--- | :---: |
| Recall theo chuỗi | Số kịch bản tấn công được phát hiện thành chuỗi ≥ 2 giai đoạn / tổng kịch bản tấn công | ≥ 0,9 |
| Precision theo chuỗi | Số chuỗi mức ≥ Trung bình thực sự là tấn công / tổng chuỗi mức ≥ Trung bình | ≥ 0,8 |
| Độ phân mảnh | Số chuỗi sinh ra cho mỗi kịch bản (lý tưởng = 1) | ≤ 1,5 |
| Tỉ lệ gộp nhầm | Số chuỗi chứa sự kiện của ≥ 2 kịch bản khác nhau (KB5) | 0 |
| Độ chính xác giai đoạn | Số sự kiện gán đúng giai đoạn / số sự kiện có đáp án | ≥ 0,85 |
| Thời gian phát hiện | Từ sự kiện đầu tiên tới khi chuỗi được nâng mức (realtime) | ≤ 5 giây sau sự kiện thứ 2 |
| Hiệu năng API | `/chains` trên cửa sổ 24h / 7 ngày (trung vị của 5 lần chạy) | < 1 s / < 3 s |
| Hiệu năng UI | Long Tasks > 50 ms khi hiển thị 50 chuỗi + bão 1.000 alert (Chrome CDP như GĐ4) | 0 |

---

## 6. Lộ trình GĐ5 (đề xuất, 8 tuần)

| Tuần | Thời gian | Hạng mục | Kết quả bàn giao | Tiêu chí chấp nhận |
| :-: | :--- | :--- | :--- | :--- |
| **W0** | 07–11/12/2026 | Chốt thiết kế với thầy Đồng | Báo cáo này + bản nháp `stage_map.json` + mockup | Chốt được các câu hỏi ở mục 8 |
| **W1–W2** | 14–25/12 | **5.1 Lab và dữ liệu có đáp án** | Vagrantfile lab, cấu hình Suricata (Modbus + ET Open + luật ICS), rule Wazuh bổ sung, script KB1–KB5 sinh file nhãn đáp án | Mỗi kịch bản chạy lặp lại được; KB1 sinh tín hiệu đủ ≥ 4 giai đoạn |
| **W3–W4** | 28/12–08/01/2027 | **5.2 Backend nối chuỗi dạng batch** | `stage_map.json` + schema, bộ dò D1–D7, bộ nối chuỗi, chấm điểm, API `/chains` và `/chains/:id`, unit test, script `eval-chains.js` | Đạt mục tiêu recall / precision / phân mảnh trên KB1–KB5; ESLint và Jest pass |
| **W5–W6** | 11–22/01 | **5.3 Giao diện** | Danh sách chuỗi, dòng thời gian, phủ lên đồ thị Purdue, bảng bằng chứng, nút Xác nhận / Báo nhầm | Đo trên Chrome: 0 Long Tasks; ảnh chụp trước/sau |
| **W7** | 25–29/01 | **5.4 Realtime** | Bộ nối chuỗi tăng dần trên `AlertBus` + SSE `chain_update` + chống bão | Thời gian phát hiện ≤ 5 s; bão 1.000 alert không nghẽn |
| **W8** | 01–05/02 | **5.5 Đánh giá và bàn giao** | Báo cáo đánh giá (lặp 5 lần, trung bình ± độ lệch), tài liệu, các MR theo `git_conventions.md` | Thầy duyệt MR; có dự phòng trước kỳ nghỉ Tết |

**Chiến lược nhánh và MR:**
- Mỗi hạng mục 5.1 → 5.4 một nhánh và một MR nhỏ, xếp chồng: `feat/otsd-attack-chain-lab` → `-backend` → `-ui` → `-realtime`.
- Commit theo Conventional Commits như hai MR `!28` / `!30`.

---

## 7. Rủi ro & cách giảm thiểu

| Rủi ro | Mức | Giảm thiểu |
| :--- | :---: | :--- |
| Dữ liệu `.25` không có tấn công thật → khó thuyết phục | Cao | Lab có đáp án KB1–KB5; tách rõ "kết quả trên lab" và "chạy thử trên dữ liệu `.25`" |
| Báo nhầm do quản trị hợp lệ (như `30.1.1.40`) | Cao | Danh sách quản trị (giảm trọng số), khung bảo trì, phản hồi của kỹ sư, KB3 làm đối chứng |
| Rule gán nhầm hoặc gán quá nhiều tactic (`87702`, `5715`) | TB | `stage_map.json` ưu tiên theo `rule.id`; bỏ qua nguồn hạ tầng |
| Gộp nhầm khi nhiều cuộc tấn công cùng lúc hoặc NAT gom IP | TB | Dùng `nat_resolver`; KB5; giới hạn độ dài và số sự kiện của chuỗi |
| Lệch đồng hồ giữa các nguồn log | TB | Đồng bộ NTP trong lab; dung sai ±2 s khi sắp thứ tự |
| Không được ghi lên `.25` để lưu chuỗi | TB | Tính theo yêu cầu và lưu trong RAM; chỉ tạo index `otsd-attack-chains-*` ở môi trường dev, hoặc khi được duyệt |
| Bật thêm bộ luật Suricata làm tăng khối lượng log | Thấp | Chỉ bật trong lab; lọc tại nguồn bằng `<level>` / `<rule_id>` như GĐ4 |

---

## 8. Câu hỏi cần chốt với thầy Đồng

1. Dùng **mô hình 6 giai đoạn** ở mục 4.1, hay bám sát ICS Cyber Kill Chain 2 pha của SANS?
2. Phạm vi đề tài: **nối chuỗi theo quy tắc có giải thích được** (đề xuất), hay cần thêm hướng học máy (ví dụ dùng plugin `anomaly-detection` / `ml` có sẵn trên cụm)?
3. Thứ tự ưu tiên: **batch trước rồi realtime** (đề xuất), hay realtime ngay từ đầu?
4. Có được dựng **lab tấn công riêng** và bật log `pf` phía LAN + bộ luật Suricata ICS không? Có cần dùng thêm bộ dữ liệu công khai về ICS để đối chiếu không?
5. Nơi lưu kết quả chuỗi và phản hồi của kỹ sư: chỉ RAM, index riêng trên môi trường dev, hay được phép tạo index trên cụm chung?
6. Danh sách **subnet quản trị và khung giờ bảo trì** chính thức của lab (`30.1.1.0/24`?).
7. Mục tiêu đánh giá ở mục 5 đã phù hợp yêu cầu đề tài chưa?

---

## Phụ lục — Truy vấn đã dùng (rút gọn)

```json
POST wazuh-alerts-4.x-*/_search
{ "size": 0, "query": { "exists": { "field": "rule.mitre.id" } },
  "aggs": { "tactic": { "terms": { "field": "rule.mitre.tactic", "size": 50 } },
            "rules":  { "terms": { "field": "rule.id", "size": 60 } } } }

POST wazuh-archives-4.x-*/_search   // dò quét theo cửa sổ 5 phút
{ "size": 0, "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-7d" } } },
    { "exists": { "field": "data.action" } }, { "term": { "data.srcip": "<src>" } } ] } },
  "aggs": { "w": { "date_histogram": { "field": "timestamp", "fixed_interval": "5m" },
    "aggs": { "dports": { "cardinality": { "field": "data.dstport" } },
              "dsts":   { "cardinality": { "field": "data.dstip" } } } } } }
```
