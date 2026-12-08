# Tài liệu tự học: Xây dựng bộ nối chuỗi tấn công cho otsd-graph

*Biên soạn ngày 08/12/2026, dựa trên báo cáo khảo sát máy lab .25 và lộ trình GĐ5. Đi từ khái niệm nền đến cách cài đặt và đánh giá.*

## 0. Cách dùng tài liệu

Sau khi học xong, bạn cần tự làm được năm việc:

1. Gán **giai đoạn** (S1–S6) cho một cảnh báo bất kỳ và giải thích được vì sao.
2. Viết các **bộ dò** (quét cổng, dò mật khẩu, lần đầu xuất hiện) bằng truy vấn OpenSearch.
3. **Nối** các sự kiện rời rạc thành chuỗi theo kẻ tấn công, theo máy bị tác động và theo pivot.
4. **Chấm điểm** chuỗi theo cách giải thích được, và kiểm tra bằng tay từng ví dụ.
5. **Đánh giá** bằng kịch bản có đáp án (recall, precision, phân mảnh, gộp nhầm).

| Bước | Mục | Việc làm | Sản phẩm |
| :-: | :-: | :-- | :-- |
| 1 | 1–2 | Điền `stage_map` cho 10 rule thật | Bảng rule → giai đoạn |
| 2 | 3 | Viết bộ dò D2 và D3 trên dữ liệu .25 (chỉ đọc) | 2 truy vấn + bảng phân loại nguồn |
| 3 | 5 | Cài thuật toán nối chuỗi | Script chạy trên dữ liệu xuất |
| 4 | 6 | Tính bảng điểm KB1–KB3 | Bảng điểm khớp kỳ vọng |
| 5 | 4, 8, 9 | Dựng lab, chạy kịch bản | File nhãn đáp án + log |

Quy ước: câu có chữ “theo trí nhớ” là điều chưa được kiểm chứng với tài liệu chính thức. Hãy đối chiếu trước khi đưa vào báo cáo gửi thầy.

## 1. Khung khái niệm

### 1.1 Vì sao cần “chuỗi”

Một cảnh báo lẻ như “đăng nhập SSH thành công” thường vô hại. Nhưng nếu cùng nguồn đó trước đó đã quét cổng, rồi dò mật khẩu thất bại nhiều lần, thì ba sự kiện ghép lại là một cuộc xâm nhập đang tiến triển. Chuỗi đưa **ngữ cảnh** vào: cùng ai, cùng đích, theo thứ tự thời gian, tiến dần về tài sản quan trọng. Trong OT, thứ tự còn mang nghĩa an toàn: càng xuống thấp trong mô hình Purdue càng gần tác động vật lý.

### 1.2 Cyber Kill Chain (Lockheed Martin)

Bảy bước tuần tự: trinh sát, vũ khí hóa, phát tán, khai thác, cài đặt, điều khiển từ xa (C2), thực hiện mục tiêu. Hạn chế: sinh ra cho xâm nhập IT kiểu phần mềm độc hại, giả định tuyến tính, và không có bước riêng cho tác động lên quy trình vật lý.

### 1.3 ICS Cyber Kill Chain (SANS)

Theo trí nhớ, gồm hai pha. Pha 1 là xâm nhập hệ thống IT (lập kế hoạch, chuẩn bị, xâm nhập, quản lý và duy trì chỗ đứng). Pha 2 là phát triển và thực thi tấn công vào hệ thống điều khiển (phát triển và tinh chỉnh, kiểm thử, tấn công ICS). Ý nghĩa với bạn: một cuộc tấn công OT thường **đi từ IT xuống OT**, nên bộ nối chuỗi phải nối được hai thế giới đó. Đây là lý do plugin có sẵn `purdueLevel`.

### 1.4 MITRE ATT&CK

- **Tactic** là mục tiêu tại một bước (một cột của ma trận). **Technique** là cách đạt mục tiêu (mã `T1110` là Brute Force). **Sub-technique** là biến thể (`T1110.001`).
- Bản **Enterprise** có 14 tactic: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact.
- Bản **ICS** (mã dạng `T0855`), theo trí nhớ có khoảng 12 tactic, không có Reconnaissance, Resource Development và Exfiltration, nhưng có thêm *Inhibit Response Function* và *Impair Process Control*. Hãy mở ma trận ICS trên attack.mitre.org, chép danh sách đúng của phiên bản hiện hành và đối chiếu với bảng ở mục 1.5.
- Wazuh gắn nhãn **Enterprise** vào rule qua `rule.mitre.id`, `rule.mitre.tactic`, `rule.mitre.technique`. Cả ba đều là **mảng**.

**Vì sao một rule có nhiều tactic?** Vì một technique có thể thuộc nhiều tactic. Ví dụ T1078 (Valid Accounts) nằm ở Defense Evasion, Persistence, Privilege Escalation và Initial Access. Rule `5715` (SSH đăng nhập thành công) gắn T1078 và T1021 nên mang tới 5 tactic. Hệ quả: đừng coi tactic của Wazuh là “giai đoạn”. Cần một bước **chọn giai đoạn chính** (mục 1.6).

### 1.5 Mô hình 6 giai đoạn của plugin

| Giai đoạn | Tactic Enterprise gộp vào | Ví dụ tín hiệu |
| :-- | :-- | :-- |
| **S1 Trinh sát** | Reconnaissance, Discovery | Quét mạng, nghe lén, dò API |
| **S2 Truy cập ban đầu** | Initial Access, Credential Access | Dò mật khẩu, đăng nhập đúng sau chuỗi sai |
| **S3 Chiếm giữ và né tránh** | Execution, Persistence, Privilege Escalation, Defense Evasion | Đổi cấu hình, tạo user, tắt agent, đổi file |
| **S4 Di chuyển ngang** | Lateral Movement | Máy bị chiếm kết nối sang máy khác, xuyên tầng Purdue |
| **S5 Điều khiển và đẩy dữ liệu ra** | Collection, Command and Control, Exfiltration | Kết nối ra ngoài bất thường |
| **S6 Tác động OT** | Impact (ICS: Inhibit Response Function, Impair Process Control) | Lệnh ghi Modbus từ máy lạ |

Hai lưu ý khi viết báo cáo:

- **Resource Development** (kẻ tấn công chuẩn bị hạ tầng, mua tên miền, viết công cụ) nằm ngoài tầm nhìn của log, nên không có giai đoạn tương ứng. Hãy nêu rõ.
- Số thứ tự S1–S6 là **tiến trình điển hình**, không phải thứ tự thời gian bắt buộc. Kẻ tấn công có thể đẩy dữ liệu ra (S5) trước khi gây tác động (S6), và có thể quay lại S2 sau khi đã ở S4. Đừng viết thuật toán giả định thời gian luôn tăng theo số giai đoạn.

### 1.6 Bảng `stage_map` và quy tắc chọn giai đoạn

Thứ tự ưu tiên (đúng như báo cáo khảo sát):

1. Theo `rule.id`.
2. Theo `signature_id` hoặc `category` của Suricata.
3. Theo tactic có giai đoạn **sớm nhất** trong `rule.mitre.tactic`.
4. Theo `rule.groups`.
5. Không khớp gì thì trả `null`, không đưa vào chuỗi.

```ts
type Stage = 'S1' | 'S2' | 'S3' | 'S4' | 'S5' | 'S6';

interface StageMap {
  byRuleId: Record<string, Stage>;
  bySigCategory: Record<string, Stage>;
  byTactic: Record<string, Stage>;
  byGroup: Record<string, Stage>;
}

export function resolveStage(ev: Ev, m: StageMap): Stage | null {
  if (m.byRuleId[ev.ruleId]) return m.byRuleId[ev.ruleId];
  if (ev.sigCategory && m.bySigCategory[ev.sigCategory]) {
    return m.bySigCategory[ev.sigCategory];
  }
  const fromTactic = ev.tactics
    .map((t) => m.byTactic[t])
    .filter(Boolean)
    .sort();                       // 'S1' < 'S2' < ... nên sort chữ là đủ
  if (fromTactic.length) return fromTactic[0] as Stage; // sớm nhất
  for (const g of ev.groups) if (m.byGroup[g]) return m.byGroup[g];
  return null;                     // không đưa vào chuỗi
}
```

**Vì sao chọn “sớm nhất”?** Ưu điểm: nhất quán và giải thích được. Nhược điểm: kéo mọi thứ về S2/S3, và đánh mất thông tin khi rule thật sự ở giai đoạn muộn. Một lựa chọn khác là đánh dấu sự kiện “mơ hồ” và giảm trọng số. Hãy nêu lựa chọn của bạn kèm lý do.

Bản nháp 10 rule từ khảo sát, kèm điều cần kiểm tra trước khi tin:

| Rule | Mô tả | Giai đoạn | Điều cần kiểm tra |
| :-- | :-- | :-: | :-- |
| `100503` | Gọi API khi chưa có phiên | S1 | Có thể chỉ là giao diện hoặc công cụ giám sát tự gọi. Xem nguồn của 146 request |
| `5104` | Card mạng vào chế độ promiscuous | S1 | Có thể là admin chạy tcpdump hợp lệ |
| `87702` | Nhiều lần bị tường lửa chặn từ cùng nguồn | S1 | 37/40 lần là DHCP. Chỉ tính khi nguồn không phải hạ tầng. Xem nốt 3 lần còn lại |
| `100501`, `100506`, `5760`, `5710` | Đăng nhập sai | S2 | Đếm tần suất mới có ý nghĩa, một lần sai là bình thường |
| `100500`, `100505`, `5715` | Đăng nhập đúng | S2 | Chỉ tăng điểm khi đứng sau chuỗi sai |
| `100510`, `100511` | Đổi cấu hình, tạo user (rule tự viết) | S3 | Kiểm tra đã có trong khung bảo trì chưa |
| `550`, `554` | File thay đổi, file mới | S3 | Cập nhật hệ thống cũng sinh ra |
| `504`, `506` | Agent mất kết nối, agent dừng | S3 | Chỉ đáng ngờ ngoài khung bảo trì |

**Bài tập 1.** Với mỗi dòng ở trên, viết một câu trả lời cho: “Nếu rule này xuất hiện một mình, kỹ sư nên lo đến mức nào, và vì sao?” Sau đó viết `stage_map.json` hoàn chỉnh và kiểm tra bằng Ajv như `config.json`.

## 2. Dữ liệu Wazuh

### 2.1 Đường đi của một sự kiện

Agent (hoặc syslog) gửi log về Manager. **Decoder** tách log thành trường (`srcip`, `dstport`...). **Rule** khớp thì gán level, group, MITRE. Nếu level đạt ngưỡng, sự kiện được ghi vào `alerts.json`, rồi Filebeat đẩy sang Indexer thành `wazuh-alerts-4.x-*`. Nếu bật `logall_json` thì **mọi** sự kiện, kể cả không khớp rule nào, còn được ghi vào `wazuh-archives-4.x-*`.

Hệ quả thiết kế:

- Quét cổng thường **không sinh alert**, vì không rule nào khớp từng gói `pf`. Bộ dò D1, D2 phải đọc **archives** và tự tính.
- Mặc định chỉ sự kiện từ level 3 trở lên được ghi vào alerts (kiểm tra `log_alert_level` trong `ossec.conf`).
- Archives rất lớn (khoảng 221.000 doc/ngày trên .25, 91,5% là `otsd-telemetry`). Luôn lọc theo thời gian, `data.action` và nguồn trước khi aggregation.

### 2.2 Các trường cần thuộc

| Trường | Ý nghĩa | Lưu ý |
| :-- | :-- | :-- |
| `timestamp` | Thời gian sự kiện | Chú ý múi giờ (`Z` hay `+07:00`). Đổi về một múi trước khi so sánh |
| `rule.id`, `rule.level`, `rule.description` | Rule đã khớp | `level` kiểu số, 0–15 |
| `rule.groups` | Nhóm của rule | **Mảng** |
| `rule.mitre.id`, `.tactic`, `.technique` | Nhãn MITRE | **Mảng**, chỉ khoảng 10% alert trên .25 có |
| `agent.id`, `agent.name`, `agent.ip` | Máy sinh log | Không phải lúc nào cũng là nạn nhân |
| `data.srcip`, `data.dstip`, `data.dstport`, `data.protocol`, `data.action` | Log `pf` và `sshd` | `action` là `block` hoặc `pass` |
| `data.src_ip`, `data.dest_ip`, `data.dest_port`, `data.proto` | Log Suricata | Tên khác với `pf` dù cùng ý nghĩa |
| `data.alert.signature_id`, `data.alert.category`, `data.alert.severity` | Chữ ký Suricata | Dùng để gán giai đoạn |
| `data.dstuser` | User bị đăng nhập | Dùng để nối “sai rồi đúng” |

Vì hai họ tên trường khác nhau cho cùng một ý, cần một lớp **chuẩn hóa** để các bộ dò phía sau không phải biết nguồn log:

```ts
function normalize(hit: any): Ev {
  const s = hit._source;
  const d = s.data ?? {};
  return {
    ts: Date.parse(s.timestamp),
    actor: d.srcip ?? d.src_ip ?? null,
    targetIp: d.dstip ?? d.dest_ip ?? null,
    targetHost: s.agent?.ip ?? null,   // dự phòng khi log thiếu IP đích
    port: Number(d.dstport ?? d.dest_port) || null,
    ruleId: s.rule?.id,
    level: s.rule?.level,
    groups: s.rule?.groups ?? [],
    tactics: s.rule?.mitre?.tactic ?? [],
    sigCategory: d.alert?.category ?? null,
    user: d.dstuser ?? null,
  };
}
// đích của sự kiện = targetIp ?? targetHost
```

### 2.3 Kiểu dữ liệu và hệ quả khi truy vấn

Theo khảo sát, mọi trường dùng để nối chuỗi đều là `keyword`. Vì vậy dùng `term`, `terms` để lọc chính xác. IP lưu dạng `keyword` chứ không phải kiểu `ip`, nên **không lọc CIDR trực tiếp** được. Hãy dùng lại hàm `cidrToClauses` đã viết ở GĐ2. `rule.level` là `long` nên dùng được `range`.

### 2.4 Viết rule tùy chỉnh và thử bằng `wazuh-logtest`

Rule `86601` (Suricata alert) chỉ có level 3 và không gắn MITRE, nên mọi cảnh báo IDS hiện không có giai đoạn. Cách khắc phục ở phía Wazuh là thêm rule con theo từng loại chữ ký:

```xml
<group name="local,otsa,suricata,">
  <rule id="100600" level="10">
    <if_sid>86601</if_sid>
    <field name="alert.category">^Attempted Administrator Privilege Gain$</field>
    <description>Suricata: thử chiếm quyền quản trị</description>
    <mitre><id>T1190</id></mitre>
  </rule>
</group>
```

- ID rule tùy chỉnh nằm trong dải `100000–199999`.
- Theo trí nhớ, trong rule, trường của decoder JSON được viết **không có tiền tố `data.`** (ví dụ `alert.category`). Hãy xác nhận bằng `wazuh-logtest`.
- Thử bằng `/var/ossec/bin/wazuh-logtest`: dán một dòng log mẫu và xem rule nào khớp. **Chỉ làm trên Manager của lab riêng, không sửa gì trên .25.**

### 2.5 Các cạm bẫy thường gặp

- Log `sshd` và log WebGUI của OTSA thường **thiếu IP đích**, phải lấy từ `agent.ip`.
- `rule.groups` là mảng, đừng so sánh bằng `===`. Dùng `includes`.
- Rule không gắn MITRE thì trường vắng mặt, hãy mặc định `[]`.
- Lệch đồng hồ giữa các nguồn log. Dùng dung sai ±2 giây khi sắp thứ tự.
- Một cảnh báo có `agent.name` của OTSA không có nghĩa OTSA là nạn nhân, có thể OTSA chỉ là nơi ghi lại.

**Bài tập 2.** Lấy 5 alert thật từ .25 bằng `_search` với `size: 5` (chỉ đọc). Chạy từng cái qua `normalize` bằng tay, điền bảng gồm actor, đích, giai đoạn. Nếu giai đoạn ra `null`, giải thích vì sao và quyết định có cần bổ sung vào `stage_map` không.

## 3. Phát hiện dựa trên ngưỡng và baseline

### 3.1 Tư duy kỹ thuật phát hiện

Một bộ dò gồm bốn phần: **nguồn dữ liệu**, **logic**, **ngưỡng** và **ngữ cảnh** (allowlist, khung giờ, vai trò máy). Hai đại lượng luôn kéo nhau: *recall* (không bỏ sót) và *precision* (không báo nhầm). Hạ ngưỡng thì bắt được nhiều hơn nhưng báo nhầm tăng, kỹ sư mệt vì quá nhiều cảnh báo (alert fatigue) rồi bỏ qua cả cảnh báo thật.

**Vì sao precision khó hơn tưởng (base rate).** Giả sử trong 10.000 sự kiện chỉ có 1 sự kiện là tấn công thật. Bộ dò bắt được đủ sự kiện đó (recall 100%) nhưng báo nhầm 1% sự kiện lành, tức khoảng 100 cảnh báo nhầm. Kết quả: 1 đúng trên 101 cảnh báo, precision chỉ khoảng 1%. Đây là lý do allowlist, baseline và chấm điểm theo chuỗi quan trọng hơn việc chỉnh ngưỡng. Nó cũng giải thích vì sao dữ liệu .25 (hoạt động lab, hầu như không có tấn công thật) cho ra toàn dương tính giả.

### 3.2 Ba kiểu bộ dò

| Kiểu | Ví dụ | Cách hoạt động | Điểm yếu |
| :-- | :-- | :-- | :-- |
| **Ngưỡng theo cửa sổ** | D1, D2, D3 | Đếm trong N phút, so với ngưỡng | Cửa sổ cố định cắt đôi cuộc tấn công. Ngưỡng sai thì báo nhầm hoặc bỏ sót |
| **Lần đầu xuất hiện** (first-seen) | D4, D6 | So với tập (nguồn, đích, cổng) đã thấy trong lịch sử | Cần baseline sạch. Hệ thống mới chạy thì mọi thứ đều là “lần đầu” |
| **Khớp chữ ký** | D5 (Modbus write) | Khớp mẫu của Suricata hoặc rule Wazuh | Chỉ bắt được cái đã có chữ ký, phụ thuộc parser giao thức đã bật |

### 3.3 Cửa sổ thời gian

- **Cửa sổ cố định (tumbling)** 5 phút: dễ làm, nhưng cuộc quét bắt đầu lúc 4:50 và kết thúc lúc 5:10 bị cắt làm đôi, mỗi nửa nằm dưới ngưỡng.
- **Cửa sổ trượt**: chính xác hơn nhưng tốn hơn. Cách rẻ là chạy hai lượt `date_histogram` lệch nhau (tham số `offset`, ví dụ 0 và 150 giây) rồi lấy hợp kết quả.
- Lưu ý: `cardinality` (đếm số giá trị khác nhau) **không cộng được** giữa các bucket, vì hai bucket có thể chứa cùng một cổng. Muốn cửa sổ trượt thật sự thì phải truy vấn lại trên khoảng mới, không cộng các bucket nhỏ.

### 3.4 Bốn bộ dò mẫu với truy vấn OpenSearch

**D1 (quét dọc) và D2 (quét ngang)** dùng cùng một khung. Khác nhau ở chỗ đếm cái gì:

```json
POST wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-24h" } } },
    { "exists": { "field": "data.action" } }
  ] } },
  "aggs": { "w": {
    "composite": { "size": 1000, "sources": [
      { "win": { "date_histogram": { "field": "timestamp", "fixed_interval": "5m" } } },
      { "src": { "terms": { "field": "data.srcip" } } },
      { "dst": { "terms": { "field": "data.dstip" } } }
    ] },
    "aggs": { "ports": { "cardinality": { "field": "data.dstport" } } }
  } }
}
```

- **D1:** giữ bucket có `ports` ≥ 20 (một nguồn, một đích, nhiều cổng). Lọc ngưỡng ở phía code.
- **D2:** đổi các nguồn của `composite` thành (`win`, `src`, `dstport`) và đếm `cardinality` của `data.dstip`. Giữ bucket có ≥ 10 đích khác nhau trên cùng một cổng.
- **Phân trang:** kết quả có `after_key`, truyền lại vào `composite.after` để lấy trang kế tiếp.
- **Hiệu năng:** 7 ngày với hàng trăm nghìn sự kiện mỗi ngày rất nặng. Hãy chạy thử với 24 giờ, đo `took`, rồi mới mở rộng. Lọc thêm `data.protocol` nếu chỉ quan tâm TCP.

**D3 (dò mật khẩu)** đọc từ alerts, vì đã có rule đăng nhập sai:

```json
POST wazuh-alerts-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-24h" } } },
    { "terms": { "rule.id": ["5760", "5710", "100501", "100506"] } }
  ] } },
  "aggs": { "w": { "composite": { "size": 500, "sources": [
    { "win": { "date_histogram": { "field": "timestamp", "fixed_interval": "2m" } } },
    { "src": { "terms": { "field": "data.srcip", "missing_bucket": true } } },
    { "agent": { "terms": { "field": "agent.name" } } }
  ] } } }
}
```

Bucket có `doc_count` ≥ 5 là một lần dò mật khẩu. Cạm bẫy: `composite` **bỏ qua** tài liệu thiếu trường của một nguồn, nên log WebGUI không có `data.srcip` sẽ biến mất nếu thiếu `missing_bucket: true`.

**D4 (lần đầu xuất hiện)** làm hai bước và so sánh ở phía code:

1. Baseline: tập các nguồn đã nói chuyện tới cổng OT trong 14 ngày, tính đến 1 giờ trước.
2. Hiện tại: tập các nguồn trong 1 giờ gần nhất. Nguồn nào có ở (2) mà không có ở (1) là “lần đầu”.

```json
POST wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-14d", "lt": "now-1h" } } },
    { "terms": { "data.dstport": ["502", "102", "20000", "44818", "47808", "2404", "4840"] } }
  ] } },
  "aggs": { "src": { "terms": { "field": "data.srcip", "size": 1000 } } }
}
```

Vì `data.dstport` là `keyword` nên giá trị cổng viết thành chuỗi. Truy vấn thứ hai giống hệt, chỉ đổi khoảng thời gian. Baseline phải **tính lại từ dữ liệu lịch sử mỗi lần khởi động**, đừng chỉ giữ trong RAM, nếu không mỗi lần khởi động lại mọi thứ đều thành “lần đầu”.

### 3.5 Allowlist đúng cách

Có ba loại: **hạ tầng** (OTSA, NAT của Vagrant `10.0.2.2`, DHCP, broadcast), **quản trị** (subnet admin, khung bảo trì) và **dịch vụ đã biết** (cặp nguồn, đích, cổng).

Nguyên tắc:

1. Allowlist **hẹp** (nguồn + đích + cổng) tốt hơn allowlist **rộng** (chỉ nguồn). Bỏ qua cả OTSA nghĩa là kẻ chiếm được OTSA quét từ đó cũng vô hình.
2. Allowlist chỉ **hạ trọng số** các tín hiệu S1–S3, **không bao giờ che** S4–S6. Admin không có lý do ghi Modbus từ máy không phải HMI.
3. Mỗi mục có ngày hết hạn và người duyệt.
4. Đếm số cảnh báo bị che theo từng mục allowlist để kiểm tra sau.

**Bài tập 3.** Chạy D2 trên archives 24 giờ, lấy 10 nguồn đứng đầu. Lập bảng gồm: nguồn, số đích, số cổng, kết luận (hợp lệ hoặc đáng ngờ), lý do. Kỳ vọng `10.30.20.35` xuất hiện với nhiều đích nhưng ít cổng. Hãy giải thích vì sao đây là lưu lượng dịch vụ chứ không phải quét, và nó cần allowlist loại nào.

## 4. Kiến thức OT / ICS

### 4.1 Purdue và conduit

Mô hình Purdue chia mạng thành các tầng. Tóm tắt: **L0** quá trình vật lý (cảm biến, van), **L1** điều khiển (PLC, RTU), **L2** giám sát (HMI, SCADA), **L3** vận hành nhà máy (historian, MES), **L3.5** vùng đệm công nghiệp (IDMZ), **L4** mạng doanh nghiệp, **L5** mạng ngoài. Nguyên tắc: lưu lượng giữa các vùng chỉ đi qua những đường được khai báo.

Tiêu chuẩn IEC 62443 gọi vùng là **zone** và đường truyền có kiểm soát giữa hai vùng là **conduit**. Phát hiện “lệch conduit” chính xác hơn “lần đầu nhảy tầng”, vì nó biết đường nào là hợp lệ theo thiết kế:

```ts
const conduits = [
  { from: 'L4',   to: 'L3.5', ports: [22, 443, 1514, 1515], note: 'OTSD quản trị OTSA, agent về manager' },
  { from: 'L3.5', to: 'L1',   ports: [502],                 note: 'Modbus qua OTSA tới PLC' },
];

function violatesConduit(srcLevel: number, dstLevel: number, port: number): boolean {
  const ok = conduits.some(c => levelOf(c.from) === srcLevel && levelOf(c.to) === dstLevel && c.ports.includes(port));
  return !ok;
}
```

Tín hiệu phụ: khoảng cách tầng `|srcLevel − dstLevel| ≥ 2` (ví dụ L4 xuống thẳng L1). Cả hai phụ thuộc giả định “một zone = một tầng” trong cấu hình, nên cấu hình sai thì cảnh báo cũng sai theo.

### 4.2 Modbus/TCP

- Cổng 502. Mỗi gói có tiêu đề MBAP (mã giao dịch 2 byte, mã giao thức 2 byte luôn bằng 0, độ dài 2 byte, mã thiết bị 1 byte) rồi tới PDU gồm **function code** 1 byte và dữ liệu.
- Các function code cần thuộc:

| Code | Ý nghĩa | Loại |
| :-: | :-- | :-: |
| 1 | Read Coils | Đọc |
| 2 | Read Discrete Inputs | Đọc |
| 3 | Read Holding Registers | Đọc |
| 4 | Read Input Registers | Đọc |
| 5 | Write Single Coil | **Ghi** |
| 6 | Write Single Register | **Ghi** |
| 15 | Write Multiple Coils | **Ghi** |
| 16 | Write Multiple Registers | **Ghi** |
| 43 (sub 14) | Read Device Identification | Trinh sát |

- Khi lỗi, phản hồi mang function code cộng 0x80 (ví dụ 0x86 là lỗi của lệnh 6).
- Giao thức **không có xác thực và không mã hóa**: bất kỳ máy nào tới được cổng 502 đều gửi lệnh được. Vì vậy vị trí trong mạng và danh sách máy được phép (HMI) quan trọng hơn danh tính.

Chữ ký Suricata mẫu cho D5 (theo trí nhớ, hãy đối chiếu tài liệu Suricata về từ khóa `modbus`):

```
alert modbus !$HMI_NET any -> $PLC_NET 502 (msg:"OT Modbus write từ máy không phải HMI"; modbus: access write; sid:1000001; rev:1;)
```

Parser Modbus của Suricata theo trí nhớ không bật mặc định. Hãy kiểm tra plugin Suricata trên OPNsense có cho bật qua giao diện hay phải thêm cấu hình tùy chỉnh, và thử trên lab trước.

### 4.3 Các cổng giao thức OT trong báo cáo

| Cổng | Giao thức | Dùng trong |
| :-: | :-- | :-- |
| 502 | Modbus/TCP | PLC, RTU nhiều hãng |
| 102 | S7comm (Siemens) | PLC Siemens |
| 20000 | DNP3 | Điện, nước |
| 44818 | EtherNet/IP (CIP) | Rockwell/Allen-Bradley |
| 47808 | BACnet/IP (UDP) | Tòa nhà |
| 2404 | IEC 60870-5-104 | Điện lực |
| 4840 | OPC UA | Tích hợp hiện đại |
| 1911 | Niagara Fox | Tòa nhà (Tridium) |

### 4.4 Đặc thù khi giám sát OT

- **PLC/RTU thường không cài được agent**, chỉ nhìn thấy qua log mạng tại OTSA (`pf`, Suricata). Phần nhìn thấy bị giới hạn ở lưu lượng đi qua OTSA.
- Lưu lượng OT **đều đặn**: HMI hỏi PLC cứ vài giây một lần. Vì vậy baseline (ai nói chuyện với ai, cổng nào, chu kỳ nào) sạch hơn IT rất nhiều, và bộ dò “lần đầu xuất hiện” hoạt động tốt hơn.
- **NAT** làm IP thấy ở phía WAN khác IP thật phía LAN. Dùng `nat_resolver` để suy ra nguồn và đích thật trước khi nối chuỗi.
- Hệ quả an toàn: dò quét tích cực (ví dụ `nmap` mạnh) vào thiết bị OT cũ có thể làm treo thiết bị. Chỉ thử trong lab, tuyệt đối không trên thiết bị đang chạy thật.

**Bài tập 4.** Vẽ sơ đồ Purdue của lab bạn dự định dựng (kẻ tấn công, HMI, PLC giả lập, OTSA). Liệt kê các conduit hợp lệ dưới dạng bảng (từ, tới, cổng) rồi chỉ ra ba kết nối mà kịch bản KB1 sẽ tạo ra mà **không** nằm trong bảng đó.

## 5. Nối chuỗi (correlation)

### 5.1 Mô hình sự kiện chuẩn

Mọi nguồn (alert, archives, bộ dò D1–D7) được đưa về một dạng chung, mỗi sự kiện có:

```ts
interface Ev {
  ts: number;              // mili giây, đã đổi về một múi giờ
  actor: string | null;    // IP nguồn sau NAT (null nếu là sự kiện trên máy)
  targetIp: string | null; // IP đích nếu có
  targetHost: string | null; // agent.ip, dự phòng khi thiếu IP đích
  port: number | null;
  ruleId?: string;
  level?: number;
  stage: Stage | null;     // kết quả resolveStage
  user?: string | null;
}
```

Bỏ qua mọi sự kiện có `stage === null` trước khi nối. Đích của sự kiện là `targetIp ?? targetHost`.

### 5.2 Ba quy tắc nối

1. **Cùng kẻ tấn công:** sự kiện thuộc chuỗi đang mở của `actor` đó nếu cách sự kiện cuối của chuỗi không quá `Δgap` (mặc định 30 phút).
2. **Pivot (nạn nhân thành nguồn):** nếu `actor` từng là *đích* của một chuỗi, và thời gian từ lần đầu máy đó bị đánh nằm trong `[0, Δpivot]` (mặc định 2 giờ), thì sự kiện nối vào chuỗi đó. Cạnh nối này được đánh dấu **S4**.
3. **Sự kiện trên máy không có IP nguồn** (`504`, `506`, `550`, `100510`): nối vào chuỗi đang nhắm máy đó nếu cách sự kiện cuối không quá `Δhost` (mặc định 30 phút).

Bản cài đặt quét một lượt theo thời gian:

```ts
interface Chain {
  id: string;
  events: Ev[];
  actors: Set<string>;
  targets: Set<string>;
  first: number;
  last: number;
}

const P = { gap: 30 * 60e3, pivot: 2 * 3600e3, host: 30 * 60e3 };

export function buildChains(input: Ev[]): Chain[] {
  const evs = input.filter(e => e.stage !== null).sort((a, b) => a.ts - b.ts);
  const openByActor = new Map<string, Chain>();
  const hit = new Map<string, { chain: Chain; firstTs: number }>(); // máy -> chuỗi đã đánh máy đó
  const all: Chain[] = [];

  for (const e of evs) {
    const target = e.targetIp ?? e.targetHost;
    let c: Chain | undefined;

    if (e.actor) {
      c = openByActor.get(e.actor);
      if (c && e.ts - c.last > P.gap) c = undefined;        // im lặng quá lâu: đóng chuỗi cũ
      if (!c) {
        const h = hit.get(e.actor);                          // actor từng là nạn nhân?
        if (h && e.ts - h.firstTs <= P.pivot) c = h.chain;   // pivot
      }
    } else if (target) {
      const h = hit.get(target);
      if (h && e.ts - h.chain.last <= P.host) c = h.chain;  // sự kiện trên máy
    }

    if (!c) { c = newChain(); all.push(c); }
    add(c, e);
    if (e.actor) openByActor.set(e.actor, c);
    if (target) {
      const h = hit.get(target);
      if (!h || e.ts - h.firstTs > P.pivot) hit.set(target, { chain: c, firstTs: e.ts });
    }
  }
  return all;
}
```

Bạn tự viết `newChain` và `add` (cập nhật `events`, `actors`, `targets`, `first`, `last`). Hãy đọc kỹ từng nhánh `if` và tự giải thích vì sao quy tắc pivot dùng `firstTs` còn quy tắc sự kiện trên máy dùng `chain.last`.

### 5.3 Khi nào cần union-find

Nếu một actor mở được chuỗi riêng **trước khi** bị phát hiện là nạn nhân của chuỗi khác, hai chuỗi phải gộp lại. Union-find là cấu trúc gom nhóm cho đúng việc này: `find` cho biết một phần tử thuộc nhóm nào, `union` gộp hai nhóm.

```ts
class DSU {
  private parent = new Map<string, string>();
  find(x: string): string {
    if (!this.parent.has(x)) this.parent.set(x, x);
    let r = x;
    while (this.parent.get(r) !== r) r = this.parent.get(r)!;
    let c = x;                                  // nén đường đi
    while (c !== r) { const n = this.parent.get(c)!; this.parent.set(c, r); c = n; }
    return r;
  }
  union(a: string, b: string) {
    const ra = this.find(a), rb = this.find(b);
    if (ra !== rb) this.parent.set(rb, ra);
  }
}
```

Lưu ý quan trọng: union-find chỉ **gộp**, không **tách**. Việc “tách chuỗi khi im lặng quá Δgap” trong báo cáo thực chất làm bằng cách **đóng chuỗi** trong vòng quét (như dòng `c = undefined` ở trên), không phải bằng union-find. Hãy viết như vậy trong báo cáo để khỏi bị hỏi vặn.

### 5.4 Cạm bẫy và cách giảm thiểu

| Cạm bẫy | Vì sao xảy ra | Cách giảm |
| :-- | :-- | :-- |
| **Hiệu ứng cầu nối** | Một actor chung (`10.0.2.2`, OTSA, `0.0.0.0`) nối nhiều chuỗi không liên quan | Loại actor hạ tầng. Giới hạn số actor tối đa mỗi chuỗi |
| **Pivot quá rộng** | OTSA vừa bị quản trị vừa liên tục là nguồn kết nối thường (DNS, NTP) | Chỉ tính pivot khi sự kiện của máy đó có `stage`, không phải mọi sự kiện |
| **NAT che nguồn** | Nhiều máy thật dùng chung một IP | Dùng `nat_resolver` trước khi nối |
| **Tấn công chậm** | Nghỉ quá `Δgap` thì chuỗi bị tách | Gap thích ứng: chuỗi đã có ≥ 2 giai đoạn được giữ lâu hơn. Thêm KB6 để đo |
| **Sự kiện máy gây nhiễu** | `504/506` xảy ra hằng ngày trong vận hành | Chỉ nối khi đứng sau sự kiện S2 thành công của cùng chuỗi |
| **Lệch đồng hồ** | Các nguồn log không đồng bộ | Dung sai ±2 giây khi sắp thứ tự, NTP trong lab |
| **Chuỗi phình to** | Dò mật khẩu sinh hàng nghìn sự kiện | Giữ sự kiện đầu của mỗi (rule, đích) và đếm `×N`. Tối đa 5.000 sự kiện mỗi chuỗi |
| **Bộ nhớ khi realtime** | Chuỗi mở mãi không đóng | Hết hạn chuỗi sau 24 giờ không hoạt động |

### 5.5 Ví dụ thật: chuỗi của `30.1.1.40`

Trích từ khảo sát (giờ UTC, ngày 01/12). Cột giai đoạn là kết quả của `stage_map`:

| Giờ (UTC) | Rule | Sự kiện | Giai đoạn |
| :-- | :-- | :-- | :-: |
| 08:24:33 | `100500` | Đăng nhập WebGUI đúng | S2 |
| 08:24:51 | `100501` | Đăng nhập WebGUI sai ×2 | S2 |
| 08:25:01 | `100500` | Đăng nhập WebGUI đúng | S2 |
| (rải rác) | `100503` | 146 lần gọi API khi chưa có phiên | S1 |
| 08:31:53 | `5715` | SSH thành công ×3 | S2 |
| 08:41:49 | `100501` | Đăng nhập sai | S2 |
| 08:41:55 | `100500` | Đăng nhập đúng | S2 |
| 08:42:13 | `5760` | SSH sai ×2 | S2 |
| 08:42:21 | `5715` | SSH thành công | S2 |

Câu hỏi để tự suy ngẫm:

1. Tập giai đoạn của chuỗi là gì? (Đáp án: S1 và S2, gần như toàn S2.)
2. Có bao nhiêu lần “sai rồi đúng”? Mẫu này giống dò mật khẩu hay giống người gõ nhầm mật khẩu? Số lần sai nhỏ (1–2 lần) và xen kẽ với đúng nghiêng về người gõ nhầm.
3. 146 lần gọi API là một sự kiện tấn công hay là một công cụ giám sát? Hãy xem nguồn và `User-Agent` nếu log có.
4. Cần thêm ngữ cảnh gì để kết luận? Subnet quản trị, khung giờ bảo trì, và xác nhận của người vận hành.

Bài học: **cấu trúc chuỗi giống tấn công không đủ để kết luận là tấn công**. Đó là lý do hệ thống phải có allowlist, khung bảo trì và nút Xác nhận / Báo nhầm.

**Bài tập 5.** Xuất sự kiện của `30.1.1.40` ngày 01/12 từ .25 (chỉ đọc, dùng `search_after`) ra file JSON cục bộ. Chạy `normalize`, `resolveStage` và `buildChains`. Kiểm tra kết quả là **một** chuỗi và `10.0.2.2` bị loại. Không commit file dữ liệu thô lên repo công khai.

## 6. Chấm điểm chuỗi

### 6.1 Nguyên tắc

- **Giải thích được:** kỹ sư bấm vào chuỗi phải thấy từng thành phần tạo ra điểm (giai đoạn nào, cộng thêm vì lý do gì).
- **Tính theo tập giai đoạn, không theo số sự kiện.** 146 lần gọi API chỉ tính một lần S1, nên điểm không phình theo độ ồn.
- **Trọng số cấu hình được**, đặt trong file cấu hình và kiểm bằng Ajv.

Công thức trong báo cáo:

`R = Σ w_s (s thuộc tập giai đoạn) + 3·[giai đoạn tăng dần] + 3·[đi xuống tầng Purdue] + 2·[sai rồi đúng]`

với `w = {S1:1, S2:2, S3:3, S4:4, S5:4, S6:5}`. Phân loại: `R ≥ 12` Nghiêm trọng, `8–11` Cao, `4–7` Trung bình, `< 4` Thấp. Chỉ chuỗi có từ 2 giai đoạn khác nhau trở lên mới thành “chuỗi tấn công”.

### 6.2 Hai điểm phải sửa trước khi dùng

**Điểm 1: “giai đoạn tăng dần” chưa được định nghĩa.** Cần một định nghĩa tính được bằng máy. Đề xuất: lấy thời điểm xuất hiện **đầu tiên** của mỗi giai đoạn, sắp theo thời gian, rồi hỏi “có ít nhất một cặp mà giai đoạn thấp đến trước giai đoạn cao không”. Không đòi toàn chuỗi đơn điệu, vì kẻ tấn công thật có thể đẩy dữ liệu ra (S5) trước khi gây tác động (S6), như chính KB1.

**Điểm 2: danh sách quản trị phải hạ trọng số có chọn lọc.** Nhân cả điểm với 0,5 sẽ để chuỗi quản trị hợp lệ vẫn ở mức Trung bình, và còn làm che luôn S4–S6. Đề xuất (Phương án B): chuỗi thuộc danh sách quản trị mà **giai đoạn cao nhất ≤ S3** thì xếp mức Thấp (vẫn hiện trong mục “đã allowlist” để kiểm tra), còn chuỗi có S4–S6 thì **không được hạ**.

Bảng điểm đã tính theo định nghĩa trên (hãy tự tính lại từng dòng để chắc bạn hiểu):

| Chuỗi | Giai đoạn | Σw | Thứ tự (+3) | Purdue (+3) | Sai→đúng (+2) | R | Lớp (không allowlist) | Lớp (thuộc allowlist, Phương án B) |
| :-- | :-- | :-: | :-: | :-: | :-: | :-: | :-- | :-- |
| `30.1.1.40`, S2 đến trước S1 | S1, S2 | 3 | 0 | 0 | 2 | 5 | Trung bình | Thấp |
| `30.1.1.40`, S1 đến trước S2 | S1, S2 | 3 | 3 | 0 | 2 | 8 | Cao | Thấp |
| KB3 quản trị hợp lệ | S2, S3 | 5 | 3 | 0 | 0 | 8 | Cao | Thấp |
| KB2 chiếm OTSA | S2, S3 | 5 | 3 | 0 | 2 | 10 | Cao | không thuộc allowlist |
| KB1 IT sang OT | S1, S2, S4, S5, S6 | 16 | 3 | 3 | 2 | 24 | Nghiêm trọng | không bị hạ |
| KB4 nền nhiễu | chưa đủ 2 giai đoạn |  |  |  |  |  | không thành chuỗi |  |

Ba điều rút ra:

1. Hai dòng của `30.1.1.40` cho thấy **kết quả phụ thuộc vào thứ tự xuất hiện**, một chi tiết rất nhỏ trong dữ liệu. Đừng viết “kết quả đúng như kỳ vọng” dựa trên một ví dụ.
2. KB3 chỉ ra mức Thấp **nhờ allowlist**, không nhờ bộ nối chuỗi. Nếu admin không nằm trong danh sách, hệ thống vẫn báo Cao. Đó là cái giá không tránh được, và là lý do cần nút Xác nhận / Báo nhầm. Hãy thêm KB3b (admin ngoài danh sách) để đo đúng điều này.
3. **Độ nhạy:** chỉ cần đổi một trọng số đi 1 điểm là ranh giới Cao và Trung bình có thể đổi. Vì vậy chốt ngưỡng theo thứ tự lớn (ví dụ “có S4 trở lên thì ít nhất Cao”) thay vì cố chỉnh tinh từng điểm.

### 6.3 Cài đặt tham khảo

```ts
const W: Record<Stage, number> = { S1: 1, S2: 2, S3: 3, S4: 4, S5: 4, S6: 5 };
const num = (s: Stage) => Number(s[1]);

function hasOrderedPair(evs: Ev[]): boolean {
  const first = new Map<Stage, number>();           // thời điểm đầu tiên của mỗi giai đoạn
  for (const e of evs) if (!first.has(e.stage!)) first.set(e.stage!, e.ts);
  const order = [...first.entries()].sort((a, b) => a[1] - b[1]).map(([s]) => num(s));
  for (let i = 0; i < order.length; i++)
    for (let j = i + 1; j < order.length; j++)
      if (order[i] < order[j]) return true;           // thấp đến trước cao
  return false;
}

export function scoreChain(c: Chain, o: { allowlisted: boolean; purdueDown: boolean; failThenOk: boolean }) {
  const stages = [...new Set(c.events.map(e => e.stage!))];
  let r = stages.reduce((s, st) => s + W[st], 0);
  if (hasOrderedPair(c.events)) r += 3;
  if (o.purdueDown) r += 3;
  if (o.failThenOk) r += 2;
  const maxStage = Math.max(...stages.map(num));
  const forcedLow = o.allowlisted && maxStage <= 3;  // Phương án B
  const cls = forcedLow ? 'low' : r >= 12 ? 'critical' : r >= 8 ? 'high' : r >= 4 ? 'medium' : 'low';
  return { r, cls, factors: { stages, forcedLow } };
}
```

**Bài tập 6.** Viết bộ kiểm thử (Jest) cho bảng ở mục 6.2: mỗi dòng là một test với dữ liệu đầu vào dựng tay. Sau đó đổi `w` của S2 từ 2 thành 3 và xem dòng nào đổi lớp. Ghi nhận kết quả vào báo cáo như một phân tích độ nhạy.

## 7. Đánh giá

### 7.1 Nhãn đáp án và các chỉ số

Mỗi lần chạy kịch bản, ghi lại nhãn: sự kiện nào thuộc kịch bản nào. Sự kiện nền (DHCP, NTP...) có `scenario = null`. Với mỗi chuỗi dự đoán, kịch bản **chủ** là kịch bản chiếm nhiều sự kiện nhất trong chuỗi (không tính nền).

| Chỉ số | Cách tính | Mục tiêu ban đầu |
| :-- | :-- | :-: |
| **Recall theo chuỗi** | Số kịch bản tấn công có ít nhất một chuỗi dự đoán (mức ≥ Trung bình, ≥ 2 giai đoạn) làm chủ / tổng kịch bản tấn công | ≥ 0,9 |
| **Precision theo chuỗi** | Số chuỗi mức ≥ Trung bình có chủ là kịch bản tấn công / tổng chuỗi mức ≥ Trung bình. Chuỗi có chủ là KB3, KB4 hay nền là dương tính giả | ≥ 0,8 |
| **Phân mảnh** | Trung bình số chuỗi có cùng một kịch bản chủ (lý tưởng 1) | ≤ 1,5 |
| **Gộp nhầm** | Số chuỗi chứa từ 2 kịch bản, mỗi kịch bản chiếm ≥ 20% sự kiện, trên tổng chuỗi | 0 |
| **Độ chính xác giai đoạn** | Số sự kiện có nhãn được gán đúng giai đoạn / số sự kiện có nhãn | ≥ 0,85 |

```python
from collections import Counter

def owner(chain_events):
    c = Counter(e["scenario"] for e in chain_events if e["scenario"])
    return c.most_common(1)[0][0] if c else None

def fragmentation(chains):
    per = Counter(owner(c) for c in chains if owner(c))
    return sum(per.values()) / len(per) if per else 0.0
```

### 7.2 Vì sao 5 kịch bản chưa đủ

- Với 5 kịch bản tấn công, recall chỉ nhận các giá trị 0, 0,2, 0,4, 0,6, 0,8, 1. Mục tiêu “≥ 0,9” thực chất là phải đúng cả 5/5, nên một kịch bản hỏng đã rớt.
- **Chạy mỗi kịch bản nhiều lần (≥ 10)** với tham số ngẫu nhiên: thời gian nghỉ giữa các bước, tốc độ quét (`nmap -T2`, `-T3`), số luồng `hydra`, đổi IP kẻ tấn công. Báo trung bình ± độ lệch chuẩn.
- **Tách tập chỉnh và tập kiểm.** Người viết `stage_map` đồng thời là người viết kịch bản đáp án, nên rất dễ chỉnh luật cho vừa đúng các kịch bản đó (overfitting). Dùng KB1–KB3 để chỉnh ngưỡng và trọng số, rồi **khóa lại** và chỉ báo kết quả trên KB4, KB5, KB6 và các biến thể chưa từng nhìn thấy. Nói rõ trong báo cáo cái nào dùng để chỉnh.
- **Thêm KB6 tấn công chậm** (nghỉ quá `Δgap` giữa các bước). Kịch bản này sẽ làm lộ điểm yếu phân mảnh của cách gộp theo cửa sổ thời gian, và đó là điều trung thực nên trình bày.

### 7.3 Đánh giá trên dữ liệu thật .25

Dữ liệu .25 không có tấn công thật, nhưng vẫn rất có ích để đo **dương tính giả**: chạy bộ nối chuỗi trên cả 48 ngày (đọc và tính trong RAM, không ghi lên .25), rồi báo:

- Tổng số chuỗi mức ≥ Trung bình, và **số chuỗi mỗi ngày**. Kỹ sư chịu được vài chuỗi mỗi ngày, không chịu được hàng chục.
- Với từng chuỗi, giải thích nguồn gốc (quản trị hợp lệ, hạ tầng, lab). Chuỗi `30.1.1.40` là ví dụ điển hình của dương tính giả cần có ngữ cảnh.

### 7.4 Đo hiệu năng

- **API:** `/chains` trên cửa sổ 24 giờ và 7 ngày. Chạy 1 lần khởi động nguội, rồi 5 lần chính thức, báo trung vị và khoảng min–max (như GĐ4). Ghi cấu hình máy và dữ liệu lúc đo.
- **UI:** đếm Long Tasks (tác vụ chặn luồng chính trên 50 ms) bằng `PerformanceObserver`:

```js
const longTasks = [];
new PerformanceObserver((list) => {
  for (const e of list.getEntries()) longTasks.push(e.duration);
}).observe({ entryTypes: ['longtask'] });
// sau khi hiển thị 50 chuỗi và bắn bão 1.000 cảnh báo, báo longTasks.length và max
```

Đo cả kịch bản `unique` chứ không chỉ `mixed`, vì `mixed` bị gộp trùng nên rất nhẹ.

### 7.5 Thời gian phát hiện

Định nghĩa rõ hai mốc: **t0** là lúc sự kiện thứ hai của chuỗi *xảy ra* (từ nhãn đáp án), **t1** là lúc trình duyệt nhận `chain_update`. Khoảng t1 − t0 gồm hai phần: đường đi của Wazuh (analysisd, integratord sinh tiến trình cho từng cảnh báo, webhook) và phần của plugin. Hãy đo và báo **hai phần riêng**, vì chỉ phần plugin nằm trong tầm kiểm soát của bạn. Mục tiêu “≤ 5 giây” cần ghi rõ áp dụng cho phần nào.

## 8. Dựng lab tấn công có đáp án

### 8.1 An toàn trước tiên

- Chỉ chạy trong **lab cô lập** của bạn. Tuyệt đối không nhắm vào `.25`, các OTSA dùng chung, hay bất kỳ máy nào không phải của bạn.
- Quét tích cực và dò mật khẩu thật vào thiết bị OT cũ có thể làm treo thiết bị. Trong lab dùng PLC giả lập nên không sao, nhưng đây là lý do không bao giờ thử trên hệ thống thật.
- Xin sự đồng ý của thầy cho việc dựng lab tấn công (câu hỏi số 4 trong báo cáo).
- Cách cô lập: dùng mạng nội bộ của VirtualBox qua Vagrant (`private_network`), không dùng bridged. VM kẻ tấn công chỉ có mạng trong lab. Nếu cần cài gói thì bật NAT tạm rồi tắt.

### 8.2 Kiến trúc lab

| VM | Vai trò | Mạng | Cài đặt chính |
| :-- | :-- | :-- | :-- |
| `attacker` | Kẻ tấn công | Mạng “WAN lab” | `nmap`, `hydra`, `pymodbus` (client) |
| `otsa-lab` | OPNsense (firewall biên) | Cả “WAN lab” và “LAN OT” | Log `pf` trên LAN, Suricata trên LAN |
| `hmi` | Trạm HMI | “LAN OT” | Wazuh agent, `sshd`, `pymodbus` (client) |
| `plc` | PLC giả lập | “LAN OT” | `pymodbus` server cổng 502 |
| `wazuh` | Wazuh Manager | Mạng quản trị | `logall_json`, integration webhook |
| `osd-dev` | OpenSearch Dashboards dev + plugin | Mạng quản trị | `otsd-graph` nhánh đang làm |

Một đoạn Vagrantfile tối thiểu cho hai máy trong “LAN OT” (theo trí nhớ, tham số `virtualbox__intnet` tạo mạng nội bộ có tên, hãy kiểm tra với phiên bản của bạn):

```ruby
Vagrant.configure('2') do |cfg|
  cfg.vm.define 'plc' do |m|
    m.vm.box = 'ubuntu/jammy64'
    m.vm.network 'private_network', ip: '192.168.56.10', virtualbox__intnet: 'lan-ot'
  end
  cfg.vm.define 'hmi' do |m|
    m.vm.box = 'ubuntu/jammy64'
    m.vm.network 'private_network', ip: '192.168.56.20', virtualbox__intnet: 'lan-ot'
  end
end
```

### 8.3 Công cụ và log kỳ vọng

| Công cụ | Lệnh ví dụ | Giai đoạn | Log kỳ vọng |
| :-- | :-- | :-: | :-- |
| `nmap` quét ngang | `nmap -sn 192.168.56.0/24` | S1 | `pf`: một nguồn tới nhiều đích (D2) |
| `nmap` quét dọc | `nmap -sS -p 1-1024 192.168.56.20` | S1 | `pf`: một nguồn tới một đích, nhiều cổng (D1) |
| `nmap` nhận dạng và dò lỗ hổng | `nmap -sV --script vuln 192.168.56.20` | S1 | `pf` và Suricata (`ET SCAN` nếu đã nạp) |
| `hydra` dò mật khẩu | `hydra -l user -P list.txt -t 4 ssh://192.168.56.20` | S2 | `sshd` rule `5760`, `5710` (D3) |
| `ssh` thành công | `ssh user@192.168.56.20` | S2 | rule `5715` |
| Lệnh ghi Modbus | client `pymodbus` (FC6, FC16) | S6 | Suricata Modbus nếu đã bật parser (D5) |
| Kết nối ra ngoài | `curl http://<máy-ngoài-lab>` | S5 | `pf` pass từ L1–L3 ra ngoài (D7) |

PLC giả lập và client bằng `pymodbus`. API của thư viện đổi khác nhau giữa các phiên bản (ví dụ tên tham số `slave` và `device_id`, cách khởi tạo context), nên hãy đối chiếu ví dụ trong tài liệu của đúng phiên bản bạn cài. Phác thảo:

```python
# plc: máy chủ Modbus giả lập (cần quyền root để mở cổng 502)
from pymodbus.server import StartTcpServer
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusSlaveContext, ModbusServerContext

store = ModbusSlaveContext(hr=ModbusSequentialDataBlock(0, [0] * 100))
ctx = ModbusServerContext(slaves=store, single=True)
StartTcpServer(context=ctx, address=("0.0.0.0", 502))
```

```python
# hmi hoặc attacker: gửi lệnh
from pymodbus.client import ModbusTcpClient

c = ModbusTcpClient("192.168.56.10", port=502)
c.connect()
c.read_holding_registers(10, 1, slave=1)        # FC3: đọc (hành vi bình thường của HMI)
c.write_register(10, 1234, slave=1)             # FC6: ghi một thanh ghi
c.write_registers(20, [1, 2, 3], slave=1)       # FC16: ghi nhiều thanh ghi
c.close()
```

### 8.4 Bật log, luật và chuyển log về Wazuh

- **pf:** trên OPNsense, bật ghi log cho các rule của giao diện LAN (theo trí nhớ nằm ở phần chỉnh rule tường lửa, mục log). Nếu không, lưu lượng LAN/OT sẽ không có trong log, đó chính là khoảng trống ở khảo sát (mục 7).
- **Suricata:** bật IDS trên giao diện LAN, tải bộ luật ET Open, bật parser Modbus (xem lưu ý ở mục 4.2) và nạp luật ICS riêng như mẫu `sid:1000001`.
- **Chuyển log về Wazuh:** làm theo thiết kế hiện tại của nhóm (agent trên OTSA hoặc syslog về Manager).
- **Manager:** bật `<logall_json>yes</logall_json>` trong khối `<global>` của `ossec.conf`, khởi động lại Manager. Theo trí nhớ, Filebeat cũng cần bật phần archives thì dữ liệu mới vào index `wazuh-archives-4.x-*`. Hãy đối chiếu tài liệu Wazuh.
- **Giờ:** cài `chrony` hoặc `systemd-timesyncd` trên mọi VM và kiểm tra độ lệch (`chronyc tracking`). Thứ tự sự kiện trong chuỗi phụ thuộc vào đồng hồ.

### 8.5 Danh sách kiểm tra trước khi chạy kịch bản

1. Từ `attacker`, một lần `nmap -sn` sinh ra bản ghi `pf` trong archives. (Kiểm tra bằng `_search`.)
2. Một lần đăng nhập SSH sai sinh ra alert `5760` hoặc `5710`.
3. Một lệnh ghi Modbus sinh ra alert Suricata (nếu đã bật parser và luật).
4. Webhook tới `osd-dev` hoạt động, thẻ cảnh báo hiện trên giao diện.
5. Độ lệch đồng hồ giữa các VM dưới 1 giây.

**Bài tập 8.** Hoàn thành danh sách 5 mục trên và chụp lại bằng chứng (truy vấn và kết quả) cho từng mục. Mục nào không đạt thì đó chính là việc cần làm tiếp.

## 9. Chạy kịch bản và gắn nhãn đáp án

### 9.1 Các kịch bản

| Kịch bản | Các bước | Giai đoạn kỳ vọng | Mục đích |
| :-- | :-- | :-: | :-- |
| **KB1 IT sang OT** | Quét mạng, quét lỗ hổng HMI, `hydra` SSH, SSH thành công, từ HMI ghi Modbus vào PLC, `curl` ra ngoài | S1, S2, S4, S6, S5 | Chuỗi đầy đủ có pivot và đi xuống tầng Purdue |
| **KB2 Chiếm OTSA** | Dò mật khẩu WebGUI, đăng nhập, đổi cấu hình hoặc tạo user, dừng agent | S2, S3 | Dùng đúng các rule thật đang có |
| **KB3 Quản trị hợp lệ** | Admin trong subnet quản trị đăng nhập, đổi cấu hình trong khung bảo trì | S2, S3 (xếp Thấp nhờ allowlist) | Đối chứng âm |
| **KB3b Quản trị ngoài danh sách** | Như KB3 nhưng từ máy chưa khai báo | S2, S3 | Đo dương tính giả khi allowlist thiếu |
| **KB4 Nền nhiễu và bão** | DHCP, NTP, DNS định kỳ cộng 1.000 alert (dùng lại `stress-test-alerts.js`) | Không có chuỗi | Đo báo nhầm và hiệu năng |
| **KB5 Hai cuộc tấn công đan xen** | KB1 và KB2 chạy chồng thời gian từ hai IP khác nhau | Hai chuỗi tách biệt | Đo gộp nhầm |
| **KB6 Tấn công chậm** | Như KB1 nhưng nghỉ lâu hơn `Δgap` giữa các bước | S1 đến S6 | Đo phân mảnh |

Với KB6, đừng chờ 45 phút thật. Hạ `Δgap` trong cấu hình lab xuống 2 phút và nghỉ 5 phút giữa các bước, rồi ghi rõ tỉ lệ này trong báo cáo.

### 9.2 Ghi nhãn đáp án

Mỗi bước chạy một lệnh và ghi một dòng nhãn gồm: kịch bản, mã lần chạy, bước, giai đoạn kỳ vọng, thời điểm bắt đầu và kết thúc, IP nguồn và IP đích. Phác thảo công cụ chạy:

```python
import json, subprocess, time

RUN_ID = str(int(time.time()))

def step(f, scenario, name, stage, actor, target, cmd):
    t0 = time.time()
    subprocess.run(cmd, shell=True)
    t1 = time.time()
    f.write(json.dumps({
        "run": RUN_ID, "scenario": scenario, "step": name, "stage": stage,
        "actor": actor, "target": target, "t0": t0, "t1": t1,
    }) + "\n")

with open("labels.jsonl", "a") as f:
    step(f, "KB1", "sweep", "S1", "10.0.9.7", "192.168.56.0/24", "nmap -sn 192.168.56.0/24")
    step(f, "KB1", "vuln",  "S1", "10.0.9.7", "192.168.56.20",  "nmap -sV --script vuln 192.168.56.20")
    step(f, "KB1", "brute", "S2", "10.0.9.7", "192.168.56.20",  "hydra -l user -P list.txt -t 4 ssh://192.168.56.20")
```

Quy tắc gán nhãn cho sự kiện thu được: một sự kiện thuộc kịch bản K nếu `actor` hoặc `đích` của nó nằm trong tập IP của K và `ts` rơi trong khoảng từ `t0 − 2 giây` đến `t1 + 2 giây` của một bước nào đó. Sự kiện còn lại là nền (`scenario = null`). Dung sai 2 giây bù lệch đồng hồ và độ trễ ghi log.

### 9.3 Quy trình cho mỗi lần chạy

1. Khôi phục snapshot của lab về trạng thái sạch.
2. Kiểm tra độ lệch đồng hồ (NTP).
3. Ghi `RUN_ID` và phiên bản code (commit hash) cùng tham số `Δgap`, `Δpivot`, `Δhost`.
4. Chạy công cụ kịch bản.
5. **Chờ 2–3 phút** cho log về hết Manager và vào Indexer.
6. Xuất sự kiện trong khoảng từ `bắt đầu − 1 phút` đến `kết thúc + 3 phút`.
7. Gắn nhãn, chạy bộ nối chuỗi, tính các chỉ số ở mục 7.
8. Lưu kết quả (CSV) kèm bước 3 để chạy lại được.
9. Lặp lại tối thiểu 10 lần cho mỗi kịch bản, với tham số ngẫu nhiên.

### 9.4 Lỗi thường gặp khi chạy lab

- Log về chậm hơn dự kiến nên xuất quá sớm và thiếu sự kiện. Tăng thời gian chờ.
- Chỉ thấy gói `block` mà không thấy `pass` vì quên bật log cho rule cho phép.
- `nmap` quá nhanh làm tường lửa chỉ ghi một phần. Dùng `-T2` hoặc `-T3` cho nhất quán giữa các lần chạy.
- `hydra` bị khóa tài khoản hoặc bị giới hạn tốc độ nên kết quả khác nhau giữa các lần.
- Suricata bỏ gói khi quá tải. Kiểm tra số liệu thống kê của Suricata.
- Quên khôi phục snapshot, các lần chạy ảnh hưởng lẫn nhau (ví dụ máy đã được coi là “đã từng thấy” nên bộ dò lần đầu xuất hiện không còn bắt được).

**Bài tập 9.** Chạy KB1 mười lần, mỗi lần với thời gian nghỉ ngẫu nhiên giữa các bước. Lập bảng recall, phân mảnh và độ chính xác giai đoạn theo từng lần, rồi tính trung bình ± độ lệch chuẩn.
