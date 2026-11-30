# Bộ Tài liệu Bàn giao Mục 1.2 & 1.3 — OTSD Graph Plugin (`OTSD-Plugins`)

Thư mục này chứa cấu hình backend thật (Mục `1.2`) và hợp đồng JSON + dữ liệu giả lập (Mục `1.3`) để **Mảng A (`server/`)** và **Mảng B (`public/`)** chạy song song.

## 1. Danh sách file & vị trí khi ghép vào repo `OTSD-Plugins`

| File | Mục | Vị trí khi đưa vào `OTSD-Plugins` | Mục đích |
| :--- | :---: | :--- | :--- |
| `config.json` | 1.2 | `otsd-graph/server/config/otsd-graph.config.json` | Cấu hình thật cho `.25` (`otsd`, `zones`, `otsaNodes`, `ports`, `edgeSeverityRules`, `indices.profiles` gồm `pf_sshd` & `suricata`). |
| `constants.ts` | 1.3 | `otsd-graph/common/constants.ts` | Hằng số đường dẫn `/api/otsd_graph/*` và `SOURCE_LABEL` dùng chung cho A & B. |
| `types.ts` | 1.3 | `otsd-graph/common/types.ts` | Hợp đồng TypeScript chuẩn `camelCase` (khớp `kind: 'host'`, `hasAgent`, `inactive`, `countBySource`, `vulnScanStatus`). |
| `mock-graph.json` | 1.3 | `otsd-graph/public/mocks/mock-graph.json` | Response mẫu cho `POST /api/otsd_graph/query` (8 node, 10 cạnh, phủ đủ `pf_sshd` + `suricata`, `countBySource`, `icmp`, `no_dst` sshd, cạnh 2 chiều, OTSA/Ubuntu/PLC). |
| `mock-graph-large.json` | 1.3 | `otsd-graph/public/mocks/mock-graph-large.json` | Response mẫu **32 node** (`> groupingThreshold = 25`), kèm `truncated: true` và 1 node IPv6 (`fe80::1`) để B test nút **"Gom theo subnet"** (`/16`, `/24`, `/28`). |
| `mock-node-detail.json` | 1.3 | `otsd-graph/public/mocks/mock-node-detail.json` | Response mẫu cho `GET /api/otsd_graph/nodes/:id` (khung `Selection info` + 3 tab phụ), phủ đủ **3 trạng thái Tab Lỗ hổng**. |

## 2. Quy ước bắt buộc hai mảng cùng tuân thủ

1. **Đặt tên:** 100% `camelCase` (không trộn `snake_case`), mảng bảng tên là `rows`.
2. **Tiền tố định danh `id`:**
   - Thiết bị (`otsd`, `otsa`, `agent`, `unknown`): địa chỉ IP (ví dụ `"10.30.20.35"`).
   - User: `"user:<username>"` (ví dụ `"user:vagrant"`).
   - Vùng `zones`: `"zone:<zoneName>"`.
   - Nhóm subnet: `"net:<cidr>"` (ví dụ `"net:10.30.20.0/24"`).
   - Cạnh: `"<source>|<target>"`.
3. **3 trạng thái hiển thị Tab Lỗ hổng (`vulnScanStatus`):**
   - `"no_agent"` → *"Không có agent"* (`192.168.56.56`)
   - `"unsupported_os"` → *"Hệ điều hành này không được Wazuh quét lỗ hổng"* (`10.30.20.35` FreeBSD)
   - `"scanned"` + mảng `vulnerabilities` rỗng → *"Không phát hiện lỗ hổng"* (`10.30.20.25`)
   - `"scanned"` + có CVE → hiển thị bảng CVE (`10.30.20.50` Ubuntu)
4. **Cạnh gộp nhiều nguồn (`countBySource`):** Nhãn trên đồ thị hiện tổng `count`; khi bấm cạnh, `Selection info` tách rõ từng nguồn (`pf_sshd`, `suricata`).
