/**
 * Hợp đồng dữ liệu dùng chung (Mục 1.3) giữa Mảng A (server/) và Mảng B (public/)
 * trong plugin OTSD-Plugins (@2.19.6).
 *
 * Quy ước bắt buộc:
 * 1. Toàn bộ trường JSON sử dụng camelCase.
 * 2. Tiền tố định danh (id) để không trùng lặp:
 *    - Thiết bị (otsd, otsa, host): địa chỉ IP chuẩn (vd "10.30.20.35")
 *    - User (tìm theo user): "user:<username>" (vd "user:vagrant")
 *    - Vùng mạng (zones): "zone:<zoneName>" (vd "zone:Vùng OT Lab")
 *    - Nhóm subnet (khi bật gom): "net:<cidr>" (vd "net:10.30.20.0/24")
 *    - Cạnh có hướng: "<source>|<target>" (vd "10.30.20.35|10.30.20.25")
 */

export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

/**
 * Phân loại node đồng bộ với iconOf() bên public/components/graph-app.tsx:
 * - 'otsd'  -> icon server
 * - 'otsa'  -> icon firewall
 * - 'user'  -> icon user
 * - 'host'  -> hasAgent = true: icon computer; hasAgent = false: icon cube 3D
 * - 'group' -> compound node (vùng zones / nhóm subnet)
 */
export type NodeKind = 'otsd' | 'otsa' | 'host' | 'user' | 'group';

export interface PingResponse {
  pong: true;
  timestamp: string;
}

export type AgentStatus = 'active' | 'disconnected' | 'never_connected' | 'pending' | null;

/**
 * 3 trạng thái hiển thị bắt buộc cho Tab Lỗ hổng (CVE):
 * - 'no_agent'       -> "Không có agent"
 * - 'unsupported_os' -> "Hệ điều hành này không được Wazuh quét lỗ hổng" (vd FreeBSD/BSD trên OTSA)
 * - 'scanned'        -> Hiển thị bảng CVE; nếu danh sách rỗng -> "Không phát hiện lỗ hổng"
 */
export type VulnScanStatus = 'no_agent' | 'unsupported_os' | 'scanned';

export interface GraphQueryRequest {
  /** GĐ1–GĐ2: mảng 1 phần tử; GĐ3: tối đa 2 phần tử */
  indices: string[];
  timeRange: {
    from: string; // vd "now-24h" hoặc ISO-8601
    to: string; // vd "now" hoặc ISO-8601
    timeZone: string; // vd "+07:00"
  };
  target: {
    type: 'ip' | 'user';
    value: string; // vd "10.30.20.35" hoặc "vagrant"
  };
  filters: {
    otsa: string | null; // GĐ1: null; GĐ2: tên OTSA từ config
    minSeverity: SeverityLevel;
    service: string | null; // vd "ssh", "modbus", "icmp"
  };
  /** Tổng số cạnh tối đa hiển thị trên toàn đồ thị (mặc định 50; khi bật gom 500) */
  topN: number;
}

export interface GraphMeta {
  indices: string[];
  centerId: string;
  topN: number;
  truncated: boolean;
  /** Tổng số log bị ẩn (sum_other_doc_count từ OpenSearch + các cạnh bị cắt ngoài topN) */
  otherLogs: number;
  shownPairs: number;
  totalPairs: number;
  queryTimeMs: number;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: NodeKind;
  ip: string | null; // null khi kind === 'user' hoặc 'group'
  tier: 0 | 1 | 2;
  otsa: string | null;
  zone: string | null;
  parent: string | null; // id của compound node nếu nằm trong vùng/nhóm
  expandable: boolean; // GĐ1: false; GĐ3: true cho node OTSA có tầng sau
  agentId: string | null;
  hasAgent: boolean;
  agentStatus: AgentStatus;
  /** true khi agent đã ngắt kết nối hoặc không có log trong khung thời gian (vẽ icon xám + vòng nét đứt) */
  inactive: boolean;
  vulnScanStatus: VulnScanStatus;
  os: string | null;
  mac: string | null;
  group: string | null;
  logsOut: number;
  logsIn: number;
  maxLevel: number;
  severity: SeverityLevel;
  lastSeen: string; // ISO-8601 kèm múi giờ "+07:00"
}

export interface GraphEdge {
  id: string; // `${source}|${target}`
  source: string;
  target: string;
  /** Tên dịch vụ (từ cổng trong config.ports) hoặc tên giao thức (vd "icmp" từ data.proto) */
  services: string[];
  /** Tổng số bản ghi log trên cạnh (cộng mọi profile) */
  count: number;
  /** Tách số lượng log theo từng profile nguồn, vd { pf_sshd: 64, suricata: 11 } */
  countBySource: Record<string, number>;
  packets: number | null;
  bytes: number | null;
  maxLevel: number;
  severity: SeverityLevel;
  lastSeen: string;
  sources: string[]; // Danh sách index đóng góp cạnh này (sẵn cho GĐ3)
}

export interface GraphRow {
  edgeId: string;
  src: string;
  dst: string;
  services: string[];
  count: number;
  countBySource: Record<string, number>;
  maxLevel: number;
  severity: SeverityLevel;
  lastSeen: string;
  otsaSrc: string | null;
  otsaDst: string | null;
}

export interface GraphQueryResponse {
  meta: GraphMeta;
  nodes: GraphNode[];
  edges: GraphEdge[];
  rows: GraphRow[];
}

/* ---------- API Chi tiết Node & 3 Tab phụ (GET /api/otsd_graph/nodes/:id) ---------- */

export interface AlertItem {
  timestamp: string;
  ruleId: string;
  description: string;
  level: number;
  severity: SeverityLevel;
  groups: string[];
  sourceProfile: string; // vd "pf_sshd" | "suricata" | "host"
}

export interface VulnerabilityItem {
  cve: string;
  cvssScore: number;
  severity: SeverityLevel;
  packageName: string;
  packageVersion: string;
  detectedAt: string;
}

export interface PackageItem {
  name: string;
  version: string;
  vendor: string | null;
  installedAt: string | null;
}

export interface NodeDetailResponse {
  nodeId: string;
  ip: string | null;
  hasAgent: boolean;
  agent: {
    id: string;
    name: string;
    status: AgentStatus;
    os: string;
    version: string;
    group: string | null;
    mac: string | null;
    interfaces: Array<{
      name: string;
      mac: string;
      state: string;
      ip: string | null;
    }>;
  } | null;
  alerts: AlertItem[];
  vulnScanStatus: VulnScanStatus;
  vulnerabilities: VulnerabilityItem[];
  packages: PackageItem[];
}
