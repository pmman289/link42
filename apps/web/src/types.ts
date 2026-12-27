export type NodeItem = {
  id: number;
  revision?: string | null;
  name: string;
  hostname: string | null;
  region: string | null;
  management_ip: string | null;
  public_ip: string | null;
  endpoint_ips: string[];
  internal_ipv4s: string[];
  topology_endpoint: string | null;
  github_proxy_url: string | null;
  agent_controller_url?: string | null;
  topology_x: number | null;
  topology_y: number | null;
  topology_locked: boolean;
  agent_version: string | null;
  agent_protocol_version: number | null;
  agent_capabilities: string[];
  agent_platform: Record<string, unknown>;
  agent_update_status: string | null;
  agent_last_error: string | null;
  middleware_install_status: string | null;
  status: string;
  last_seen_at: string | null;
};

export type ConfigItem = {
  id: number;
  revision?: string | null;
  node_config_owned?: boolean | null;
  node_id: number;
  name: string;
  tunnel_ips: string[];
  listen_port: number | null;
  has_private_key: boolean;
  public_key: string | null;
  mtu: number | null;
  source: string;
  managed: boolean;
  enabled: boolean;
  table_name: string | null;
  dns: string[];
  interface_custom_config: string | null;
  runtime_status: string;
  primary_peer_endpoint_host: string | null;
  primary_peer_endpoint_port: number | null;
  primary_peer_allowed_ips: string[];
  monitor_summary: LinkMonitorSummary | null;
  warnings: string[];
};

export type ConnectionEndpointItem = {
  id: number;
  endpoint_ref: string;
  node_id: number;
  node_name: string | null;
  role: "local" | "peer" | string;
  interface_name: string;
  tunnel_ips: string[];
  mtu: number | null;
  routes: string[];
  runtime_status: string;
  protocol_config: Record<string, unknown>;
  last_error: string | null;
  monitor_summary: LinkMonitorSummary | null;
};

export type ConnectionItem = {
  id: number;
  revision?: string | null;
  connection_ref: string;
  protocol_type: "wireguard" | "gre" | string;
  protocol_label: string;
  name: string;
  source: string;
  managed: boolean;
  status: string;
  endpoints: ConnectionEndpointItem[];
  warnings: string[];
};

export type LinkMonitorSummary = {
  monitor_id: number;
  target_host: string;
  enabled?: boolean;
  last_success?: boolean | null;
  last_latency_ms: number | null;
  avg_latency_ms: number | null;
  min_latency_ms: number | null;
  max_latency_ms: number | null;
  jitter_ms: number | null;
  packet_loss: number;
  stability_score: number;
  status: "healthy" | "warning" | "critical" | "unknown";
  sample_count: number;
  last_checked_at: string | null;
};

export type LinkMonitor = {
  id: number;
  node_id: number;
  interface_id: number | null;
  connection_endpoint_id: number | null;
  name: string;
  target_host: string;
  interval_seconds: number;
  retention_days: number;
  enabled: boolean;
  next_due_at: string | null;
  last_checked_at: string | null;
  summary: LinkMonitorSummary | null;
};

export type LinkMonitorSample = {
  checked_at: string;
  success: boolean;
  latency_ms: number | null;
  error: string | null;
};

export type LinkMonitorSamplesResponse = {
  monitor: LinkMonitor;
  summary: LinkMonitorSummary | null;
  samples: LinkMonitorSample[];
};

export type MonitorDialogTarget = {
  key: string;
  apiPath: string;
  nodeId: number;
  nodeName: string;
  subject: string;
  serviceManager: string;
  suggestedIp?: string;
};

export type TopologyNode = {
  id: number;
  name: string;
  status: string;
  hostname: string | null;
  region: string | null;
  endpoint_ips: string[];
  topology_endpoint: string | null;
  agent_version: string | null;
  agent_platform: Record<string, unknown>;
  topology_x: number | null;
  topology_y: number | null;
  topology_locked: boolean;
};

export type TopologyEdge = {
  id: string;
  connection_ref: string | null;
  protocol_type: "wireguard" | "gre" | string;
  protocol_label: string;
  local_node_id: number;
  peer_node_id: number;
  local_interface_id: number;
  peer_interface_id: number;
  local_interface_name: string;
  peer_interface_name: string;
  local_status: string;
  peer_status: string;
  middleware_type: string | null;
  local_monitor: LinkMonitorSummary | null;
  peer_monitor: LinkMonitorSummary | null;
};

export type TopologyDisplayEdge = TopologyEdge & {
  link_count: number;
  links: TopologyEdge[];
};

export type TopologyResponse = {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
};

export type PeerItem = {
  id: number;
  interface_id: number;
  name: string | null;
  public_key: string;
  has_preshared_key: boolean;
  allowed_ips: string[];
  endpoint_host: string | null;
  endpoint_port: number | null;
  persistent_keepalive: number | null;
  peer_custom_config: string | null;
  peer_node_id: number | null;
  peer_interface_id: number | null;
};

export type ManagedLink = {
  local_interface: ConfigItem;
  peer_interface: ConfigItem;
  local_peer: PeerItem;
  peer_peer: PeerItem;
  middleware: MiddlewareConfig | null;
  local_endpoint_host: string | null;
  local_endpoint_port: number | null;
  peer_endpoint_host: string | null;
  peer_endpoint_port: number | null;
};

export type ManagedCreateProtocol = "wireguard" | "gre";
export type ManualCreateProtocol = "wireguard" | "gre";

export type MiddlewareConfig = Udp2RawMiddleware | MimicMiddleware;

export type Udp2RawMiddleware = {
  type: "udp2raw";
  enabled: boolean;
  server_side: "local" | "peer";
  server_listen_host: string;
  server_connect_host: string | null;
  server_listen_port: number;
  server_forward_host: string | null;
  server_forward_port: number | null;
  client_listen_host: string;
  client_listen_port: number;
  raw_mode: string;
  cipher_mode: string;
  auth_mode: string;
  has_password: boolean;
  auto_rule: boolean;
};

export type MimicMiddleware = {
  type: "mimic";
  enabled: boolean;
  local_bind_interface: string;
  peer_bind_interface: string;
  xdp_mode: "auto" | "native" | "skb";
  link_type: "eth" | "none";
  handshake_interval: number | null;
  keepalive_interval: number | null;
  padding: number | null;
};

export type ChangePlan = {
  id: number;
  title: string;
  status: string;
  summary: string;
  diff: string;
  affected_node_ids: number[];
  task_status: string | null;
  task_result: Record<string, unknown> | null;
};

export type TaskRequestResult = {
  task_id: number | null;
  status: string;
  message: string;
  result: Record<string, unknown> | null;
};

export type AgentTaskStatus = {
  id: number;
  node_id: number;
  type: string;
  status: string;
  result: Record<string, unknown> | null;
};

export type NodePluginAction = {
  name: string;
  task_type: string;
  risk: string;
  requires_confirm: boolean;
};

export type NodePluginStatus = {
  type: string;
  display_name: string;
  description: string;
  min_agent_version: string;
  capabilities: string[];
  actions: NodePluginAction[];
  available: boolean;
  missing_capabilities: string[];
  agent_version: string | null;
  version_supported: boolean;
  node_status: string;
};

export type NodePluginActionResult = {
  task_id: number;
  plugin_type: string;
  action: string;
  status: string;
  message: string;
};

export type BirdResource = {
  resource_key: string;
  path: string;
  name: string;
  size: number;
  sha256: string;
  mtime: string;
  editable: boolean;
  is_main: boolean;
};

export type BirdFileTreeNode = {
  name: string;
  path: string;
  directories: Map<string, BirdFileTreeNode>;
  files: BirdResource[];
};

export type BirdTreeItem = {
  id: string;
  name: string;
  path: string;
  type: "directory" | "file";
  resource?: BirdResource;
  children?: BirdTreeItem[];
};

export type BirdFileDraft = {
  resource: BirdResource;
  content: string;
  originalContent: string;
  sha256: string;
};

export type PortInventorySetting = {
  range_start: number | null;
  range_end: number | null;
};

export type PortInventoryEntry = {
  revision?: string | null;
  id: number;
  node_id: number;
  protocol: "TCP" | "UDP";
  port: number;
  purpose: string;
  source: string;
  detected_process: string | null;
  detected_pid: string | null;
  detected_source: string | null;
  created_at: string;
  updated_at: string;
};

export type PortInventory = {
  setting: PortInventorySetting;
  entries: PortInventoryEntry[];
};

export type PortScanResult = {
  protocol: "TCP" | "UDP";
  port: number;
  purpose?: string;
  source?: string;
  detected_process?: string | null;
  detected_pid?: string | null;
  detected_source?: string | null;
};

export type AgentUpgradePlan = {
  node_id: number;
  current_version: string | null;
  target_version: string | null;
  upgrade_mode: "self_upgrade" | "manual" | "none" | "unavailable";
  reason: string | null;
  matched_platform: string | null;
  matched_asset: { path: string; sha256: string; size: number | null } | null;
  manual_command: string | null;
  status: string | null;
};

export type ImportCandidate = {
  id: number;
  node_id: number;
  path: string;
  interface_name: string;
  warnings: string[];
  imported: boolean;
};

export type NodeCreateResult = {
  node: NodeItem;
  agent_token: string;
  effective_controller_url?: string | null;
};

export type LoginResult = {
  token: string;
  username: string;
};

export type ControllerSettings = {
  controller_url: string;
  username: string;
  site_title: string;
  site_logo_url: string;
};

export type BrandingSettings = {
  site_title: string;
  site_logo_url: string;
};

export type LookingGlassApiToken = {
  revision?: string | null;
  id: number;
  name: string;
  token_prefix: string;
  token_hint: string;
  scopes: string[];
  enabled: boolean;
  expires_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  created_at: string;
  updated_at: string;
  revoked_at: string | null;
};

export type LookingGlassApiTokenList = {
  items: LookingGlassApiToken[];
};

export type LookingGlassApiTokenCreateResult = LookingGlassApiToken & {
  token: string;
};

export type Toast = {
  id: number;
  type: "success" | "error" | "info";
  text: string;
};

export type Notify = (type: Toast["type"], message: string) => void;
