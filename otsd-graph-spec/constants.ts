export const PLUGIN_ID = 'otsdGraph';
export const PLUGIN_NAME = 'Connection Graph';

export const API_BASE_PATH = '/api/otsd_graph';
export const API_PING_PATH = `${API_BASE_PATH}/ping`;
export const API_GRAPH_QUERY_PATH = `${API_BASE_PATH}/query`;
export const API_NODE_DETAIL_PATH = `${API_BASE_PATH}/nodes/{id}`;

/**
 * Tên hiển thị của từng profile nguồn log trong countBySource.
 * Dùng chung giữa server/ (A) và public/ (B).
 */
export const SOURCE_LABEL: Record<string, string> = {
  pf_sshd: 'Tường lửa / SSH',
  suricata: 'IDS Suricata',
};
