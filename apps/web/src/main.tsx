import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Check, GitBranch, Network, Plug, Plus, RefreshCw, ShieldCheck, Upload, X } from "lucide-react";
import type { OnNodeDrag } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { pollAgentTask } from "./pollAgentTask";
import { pollWhileVisible } from "./visiblePolling";
import { useModalFocus } from "./useModalFocus";
import { connectionState } from "./connectionState";
import { useWireGuardDetails } from "./useWireGuardDetails";
import { useDeploymentPlan } from "./useDeploymentPlan";
import { managedGrePayload, manualGrePayload } from "./greForms";
import { activeMiddleware, clearSubmittedKey, managedInterfacePayload, manualInterfacePayload, manualPeerPayload, middlewareDraft } from "./wireguardForms";
import { validateForm } from "./formValidation";
import { nodeEndpointOptions } from "./nodeForms";
import { EndpointSelect, endpointOptionsFrom, greOuterIpOptionsFromNode } from "./EndpointFields";
import { NodeCreateDialog } from "./NodeProvisioning";
import { ManagedMtuField, MiddlewareFields, RouteModeField } from "./WireGuardFields";
import { LatestWrites } from "./latestWrites";
import SettingsDialog from "./SettingsDialog";
import ConfigNavigation from "./ConfigNavigation";
import ManualWireGuardEditor, { useManualEdits } from "./ManualWireGuardEditor";
import PlanDiff from "./PlanDiff";
import NodeSettingsDialog from "./NodeSettingsDialog";
import { importScanUnavailableMessage, mimicPluginStatus, nodeSupportsWgQuickImport, nodeSystemLabel, workflowStatusLabel } from "./nodePlatform";
import { AsyncPanel } from "./AsyncPanel";
import { Field, FormSection } from "./Fields";
import { RequestGeneration, StaleRequestError } from "./requestGeneration";
import {
  ipVersion,
  loginFormRule,
  managedGreCreateFormRule,
  managedGreFormRule,
  managedWireGuardFormRule,
  manualGreFormRule,
  settingsFormRule,
  wireGuardConfigFormRule,
  wireGuardPeerFormRule,
} from "./formRules";
import { api, authRequests, AUTH_EXPIRED_EVENT, DEFAULT_CONTROLLER_URL } from "./api";
import { formatPluginTaskError, formatTaskResultForUser, formatUserError, translateApiDetail } from "./errors";
import MonitorDialog from "./MonitorDialog";
import { monitorTarget } from "./monitorTarget";
import type {
  NodeItem, ConfigItem, ConnectionEndpointItem, ConnectionItem, MonitorDialogTarget, TopologyEdge, TopologyDisplayEdge, TopologyResponse,
  PeerItem, ManagedLink, ManagedCreateProtocol, ManualCreateProtocol,
  TaskRequestResult, NodePluginStatus,
  NodePluginActionResult, AgentUpgradePlan, ImportCandidate, LoginResult,
  ControllerSettings, BrandingSettings, Toast,
} from "./types";
import { ConsoleHeader, SiteLogo, ToastStack } from "./ConsoleHeader";
import LoginScreen from "./LoginScreen";
import { NodeDirectory } from "./NodeDirectory";
import NodeWorkspace from "./NodeWorkspace";
import { LinkPicker, NetworkOverview, TopologyLegend } from "./NetworkOverview";
import {
  connectionEndpointByRole, connectionEndpointForNode, connectionPeerEndpointForNode, greProtocolString,
  isNodeSelectable, nodeMap, preferredEnd, statusLabel, type Direction, type NetworkView,
} from "./networkOverview";
import "./styles.css";

const TopologyCanvas = React.lazy(() => import("./TopologyCanvas"));
const PortInventoryPanel = React.lazy(() => import("./PortInventoryPanel"));
const BirdPanel = React.lazy(() => import("./BirdPanel"));

const DEFAULT_SITE_TITLE = "Link42";
const DEFAULT_SITE_LOGO_URL = "/logo.png";
const THEME_KEY = "link42.theme";
const REFRESH_INTERVAL_MS = 5000;

// 读取本地保存的主题，未设置时跟随系统偏好。
function initialTheme(): "light" | "dark" {
  let saved: string | null = null;
  try { saved = window.localStorage.getItem(THEME_KEY); } catch { /* 浏览器可能禁用本地存储。 */ }
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

// 判断节点 Agent 是否支持 GRE 任务。
function nodeSupportsGre(node: NodeItem | null): boolean {
  return Boolean(node && isNodeSelectable(node) && (node.agent_capabilities || []).includes("gre"));
}

// 判断节点 Agent 是否支持使用 IPv6 作为 GRE 外层地址。
function nodeSupportsGreIpv6(node: NodeItem | null): boolean {
  return Boolean(node?.agent_capabilities?.includes("gre.ipv6.encaplimit"));
}

// 生成通用连接 API 路径片段，避免连接引用中的冒号影响 URL。
function encodedConnectionRef(connectionRef: string): string {
  return encodeURIComponent(connectionRef);
}

// 只在已有配置与标准两地址推导值不一致时显示 GRE 高级外层覆盖值。
function greOuterOverrideValue(value: string, standardValue: string): string {
  return value && value !== standardValue ? value : "";
}

// 读取 GRE 端点协议配置中的布尔字段。
function greProtocolBoolean(endpoint: ConnectionEndpointItem | null, key: string, fallback: boolean): boolean {
  const value = endpoint?.protocol_config?.[key];
  return typeof value === "boolean" ? value : fallback;
}

// 读取 GRE 端点协议配置中的可选数字字段。
function greProtocolNumber(endpoint: ConnectionEndpointItem | null, key: string): string {
  const value = endpoint?.protocol_config?.[key];
  return typeof value === "number" ? String(value) : "";
}

// 把部署计划标题转换成中文展示。
function formatPlanTitle(title: string): string {
  const applyMatch = title.match(/^Apply WireGuard interface (.+)$/);
  if (applyMatch) return `部署 WireGuard 配置 ${applyMatch[1]}`;
  const takeOverMatch = title.match(/^Take over WireGuard interface (.+)$/);
  if (takeOverMatch) return `接管 WireGuard 配置 ${takeOverMatch[1]}`;
  return title;
}

// 把部署计划摘要转换成中文展示。
function formatPlanSummary(summary: string): string {
  const deployMatch = summary.match(/^Deploy WireGuard config for node (\d+) interface (.+)$/);
  if (deployMatch) return `向节点 ${deployMatch[1]} 下发 ${deployMatch[2]} 的 WireGuard 配置`;
  const useExistingMatch = summary.match(/^Use existing wg-quick config for node (\d+) interface (.+)$/);
  if (useExistingMatch) return `使用节点 ${useExistingMatch[1]} 上现有的 ${useExistingMatch[2]} wg-quick 配置作为接管结果`;
  const replaceMatch = summary.match(/^Back up and replace imported config for node (\d+) interface (.+)$/);
  if (replaceMatch) return `备份并替换节点 ${replaceMatch[1]} 上的导入配置 ${replaceMatch[2]}`;
  return summary;
}

// 渲染 Link42 主界面并集中管理页面状态。
function App() {
  // Link42 主界面组件，集中承载节点和连接管理流程。
  // 页面状态保持在顶层，避免在当前单页应用里引入额外状态管理。
  const [authToken, setAuthToken] = useState("cookie");
  const [authChecked, setAuthChecked] = useState(false);
  const [currentUser, setCurrentUser] = useState<string | null>(null);
  const [loginError, setLoginError] = useState("");
  const [theme, setTheme] = useState<"light" | "dark">(() => initialTheme());
  const [settings, setSettings] = useState<ControllerSettings | null>(null);
  const [settingsError, setSettingsError] = useState("");
  const controllerUrl = settings?.controller_url || DEFAULT_CONTROLLER_URL;
  const [settingsUsername, setSettingsUsername] = useState("pmman");
  const [siteTitle, setSiteTitle] = useState(DEFAULT_SITE_TITLE);
  const [siteLogoUrl, setSiteLogoUrl] = useState(DEFAULT_SITE_LOGO_URL);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [topology, setTopology] = useState<TopologyResponse>({ nodes: [], edges: [] });
  const [layoutResetVersion, setLayoutResetVersion] = useState(0);
  const [topologyDraftPositions, setTopologyDraftPositions] = useState<Record<number, { x: number; y: number }>>({});
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const selectedNodeIdRef = useRef<number | null>(null);
  const [configs, setConfigs] = useState<ConfigItem[]>([]);
  const [selectedConfigId, setSelectedConfigId] = useState<number | null>(null);
  const selectedConfigIdRef = useRef<number | null>(null);
  const [connections, setConnections] = useState<ConnectionItem[]>([]);
  const [selectedConnectionRef, setSelectedConnectionRef] = useState<string | null>(null);
  const selectedConnectionRefRef = useRef<string | null>(null);
  const [importCandidates, setImportCandidates] = useState<ImportCandidate[]>([]);
  const { plan, clearPlan, requestPlan, deploying } = useDeploymentPlan(notify);
  const manualEdits = useManualEdits();
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [createDialog, setCreateDialog] = useState<"external-protocol" | "external" | "managed-protocol" | "managed" | null>(null);
  const [manualCreateProtocol, setManualCreateProtocol] = useState<ManualCreateProtocol>("wireguard");
  const [managedCreateProtocol, setManagedCreateProtocol] = useState<ManagedCreateProtocol>("wireguard");
  const [nodeCreateOpen, setNodeCreateOpen] = useState(false);
  useModalFocus();
  const [editingNodeId, setEditingNodeId] = useState<number | null>(null);
  const editingNodeIdRef = useRef<number | null>(null);
  const [agentUpgradePlan, setAgentUpgradePlan] = useState<AgentUpgradePlan | null>(null);
  const [managedPeerNodeId, setManagedPeerNodeId] = useState<number | null>(null);
  const managedPeerNodeIdRef = useRef<number | null>(null);
  const [replaceLocalConfigId, setReplaceLocalConfigId] = useState<number | null>(null);
  const [replacePeerConfigId, setReplacePeerConfigId] = useState<number | null>(null);
  const [forceEndpointMismatch, setForceEndpointMismatch] = useState(false);
  const [middleware, setMiddleware] = useState(() => middlewareDraft());
  const middlewareType = activeMiddleware(middleware);
  const udp2rawServerSide = middleware.serverSide;
  const initializedManagedLinkDraftConfigIdRef = useRef<number | null>(null);
  const [peerNodeConfigs, setPeerNodeConfigs] = useState<ConfigItem[]>([]);
  const [importCandidatesExpanded, setImportCandidatesExpanded] = useState(false);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [deleteNodeConfig, setDeleteNodeConfig] = useState(false);
  const [topologyFullscreenOpen, setTopologyFullscreenOpen] = useState(false);
  const [topologyResetConfirmOpen, setTopologyResetConfirmOpen] = useState(false);
  const [monitor, setMonitor] = useState<MonitorDialogTarget | null>(null);
  const [nodePlugins, setNodePlugins] = useState<NodePluginStatus[]>([]);
  const [nodePluginDialogOpen, setNodePluginDialogOpen] = useState(false);
  const [activeNodePluginType, setActiveNodePluginType] = useState("");
  const [nodePluginError, setNodePluginError] = useState("");
  const birdDirtyRef = useRef(false);
  const [birdHasUnsavedChanges, setBirdHasUnsavedChanges] = useState(false);
  const rememberBirdChanges = useCallback((dirty: boolean) => {
    birdDirtyRef.current = dirty;
    setBirdHasUnsavedChanges(dirty);
  }, []);
  const [pendingActions, setPendingActions] = useState<Set<string>>(() => new Set());
  const queries = useMemo(() => ({
    nodeTasks: new RequestGeneration(),
    editorTasks: new RequestGeneration(),
    upgradePlan: new RequestGeneration(),
    nodes: new RequestGeneration(),
    topology: new RequestGeneration(),
    configs: new RequestGeneration(),
    connections: new RequestGeneration(),
    candidates: new RequestGeneration(),
    peerConfigs: new RequestGeneration(),
  }), []);
  const pendingActionsRef = useRef(new Set<string>());
  const authEpochRef = useRef(0);
  const homeRequest = useRef<{ epoch: number } | null>(null);
  const settingsRequestsRef = useRef(new RequestGeneration());
  const pluginRequestsRef = useRef(new RequestGeneration());
  const greRefreshTimersRef = useRef<number[]>([]);
  const [networkView, setNetworkView] = useState<NetworkView>("overview");
  const [pickedLinks, setPickedLinks] = useState<string[]>([]);
  const [lastSync, setLastSync] = useState<Date | null>(null);
  const [syncFailed, setSyncFailed] = useState(false);
  const [loadingConnections, setLoadingConnections] = useState(false);
  const [connectionsError, setConnectionsError] = useState("");
  const [configsError, setConfigsError] = useState("");
  const topologyWrites = useMemo(() => new LatestWrites(), []);
  const portWrites = useMemo(() => new LatestWrites<string>(), []);
  // 统一更新当前选中节点，并同步 ref 防止异步刷新串台。
  function selectNodeId(nodeId: number | null) {
    if (selectedNodeIdRef.current !== nodeId) {
      pluginRequestsRef.current.invalidate();
      queries.nodeTasks.invalidate();
      queries.configs.invalidate();
      queries.connections.invalidate();
      queries.candidates.invalidate();
      setLoadingConnections(nodeId !== null);
      setConnectionsError("");
      setConfigsError("");
      setConfigs([]);
      setConnections([]);
      selectConfigId(null);
      selectConnectionRef(null);
    }
    selectedNodeIdRef.current = nodeId;
    setSelectedNodeId(nodeId);
  }

  // 判断异步回调返回时节点是否仍是当前选中节点。
  function isCurrentSelectedNode(nodeId: number) {
    return selectedNodeIdRef.current === nodeId;
  }

  // 统一更新当前选中配置，并同步 ref 防止异步刷新串台。
  function selectConfigId(configId: number | null) {
    if (selectedConfigIdRef.current !== configId) {
      clearPlan();
      manualEdits.reset();
      setDeleteDialogOpen(false);
      setDeleteNodeConfig(false);
    }
    selectedConfigIdRef.current = configId;
    setSelectedConfigId(configId);
  }

  // 统一更新当前选中通用连接，并同步 ref 防止异步刷新串台。
  function selectConnectionRef(connectionRef: string | null) {
    selectedConnectionRefRef.current = connectionRef;
    setSelectedConnectionRef(connectionRef);
  }

  // 统一更新受管链路对端节点，并同步 ref，避免切换选择后旧请求覆盖新表单。
  function selectManagedPeerNodeId(nodeId: number | null) {
    managedPeerNodeIdRef.current = nodeId;
    setManagedPeerNodeId(nodeId);
  }

  function selectEditingNodeId(nodeId: number | null) {
    if (editingNodeIdRef.current !== nodeId) {
      queries.editorTasks.invalidate();
      queries.upgradePlan.invalidate();
      setAgentUpgradePlan(null);
    }
    editingNodeIdRef.current = nodeId;
    setEditingNodeId(nodeId);
  }
  const selectedNode = useMemo(
    () => nodes.find((node) => node.id === selectedNodeId) || null,
    [nodes, selectedNodeId],
  );
  const selectedConfig = useMemo(
    () => configs.find((item) => item.id === selectedConfigId) || null,
    [configs, selectedConfigId],
  );
  const { peer, managedLink, detailsReady, detailsError, refreshDetails, acceptPeer, acceptManagedLink } = useWireGuardDetails(selectedConfig);
  const selectedGreConnection = useMemo(
    () => connections.find((item) => item.connection_ref === selectedConnectionRef && item.protocol_type === "gre") || null,
    [connections, selectedConnectionRef],
  );
  const selectedGreLocalEndpoint = useMemo(
    () => connectionEndpointByRole(selectedGreConnection, "local"),
    [selectedGreConnection],
  );
  const selectedGrePeerEndpoint = useMemo(
    () => connectionEndpointByRole(selectedGreConnection, "peer"),
    [selectedGreConnection],
  );
  const selectedGreNodeEndpoint = useMemo(
    () => connectionEndpointForNode(selectedGreConnection, selectedNodeId),
    [selectedGreConnection, selectedNodeId],
  );
  const selectedGreNodePeerEndpoint = useMemo(
    () => connectionPeerEndpointForNode(selectedGreConnection, selectedNodeId),
    [selectedGreConnection, selectedNodeId],
  );
  const selectedNodeOnline = selectedNode ? isNodeSelectable(selectedNode) : false;
  const availableNodePlugins = nodePlugins.filter((plugin) => plugin.available);
  const activeNodePlugin = nodePlugins.find((plugin) => plugin.type === activeNodePluginType) || nodePlugins[0] || null;
  const editingNode = useMemo(
    () => nodes.find((node) => node.id === editingNodeId) || null,
    [nodes, editingNodeId],
  );
  const managedConnection = selectedConfig?.source === "managed-node"
    ? connections.find((item) => item.protocol_type === "wireguard" && item.id === selectedConfig.id)
    : null;
  const managedPeer = managedConnection?.endpoints.find((endpoint) => endpoint.role === "peer") ?? managedLink?.peer_interface;
  const peerStatus = selectedConfig?.source === "managed-node" ? managedPeer?.runtime_status ?? "unknown" : null;
  const { running: isConfigRunning, stopped: isConfigStopped, busy: isConfigBusy } = connectionState(
    selectedConfig ? [selectedConfig.runtime_status, ...(peerStatus ? [peerStatus] : [])] : [],
  );
  const { running: isGreRunning, stopped: isGreStopped, busy: isGreBusy } = connectionState(
    selectedGreConnection?.endpoints.map((endpoint) => endpoint.runtime_status) ?? [],
  );
  const selectedGreAllNodesOnline = selectedGreConnection
    ? selectedGreConnection.endpoints.every((endpoint) => {
        const endpointNode = nodes.find((node) => node.id === endpoint.node_id);
        return Boolean(endpointNode && isNodeSelectable(endpointNode));
      })
    : false;
  const selectedGreIsManual = Boolean(selectedGreConnection && selectedGreConnection.endpoints.length === 1);
  const selectedGreLocalNode = selectedGreLocalEndpoint
    ? nodes.find((node) => node.id === selectedGreLocalEndpoint.node_id) || null
    : null;
  const selectedGrePeerNode = selectedGrePeerEndpoint
    ? nodes.find((node) => node.id === selectedGrePeerEndpoint.node_id) || null
    : null;
  const editGreLocalOuterIpDefault = greProtocolString(selectedGrePeerEndpoint, "outer_remote_ip")
    || greProtocolString(selectedGreLocalEndpoint, "outer_local_ip");
  const editGrePeerOuterIpDefault = greProtocolString(selectedGreLocalEndpoint, "outer_remote_ip")
    || greProtocolString(selectedGrePeerEndpoint, "outer_local_ip");
  const editGreLocalBindIpDefault = greOuterOverrideValue(
    greProtocolString(selectedGreLocalEndpoint, "outer_local_ip"),
    editGreLocalOuterIpDefault,
  );
  const editGreLocalRemoteIpDefault = greOuterOverrideValue(
    greProtocolString(selectedGreLocalEndpoint, "outer_remote_ip"),
    editGrePeerOuterIpDefault,
  );
  const editGrePeerBindIpDefault = greOuterOverrideValue(
    greProtocolString(selectedGrePeerEndpoint, "outer_local_ip"),
    editGrePeerOuterIpDefault,
  );
  const editGrePeerRemoteIpDefault = greOuterOverrideValue(
    greProtocolString(selectedGrePeerEndpoint, "outer_remote_ip"),
    editGreLocalOuterIpDefault,
  );
  const editGreLocalOuterIpOptions = greOuterIpOptionsFromNode(
    selectedGreLocalNode,
    editGreLocalOuterIpDefault,
  );
  const editGrePeerOuterIpOptions = greOuterIpOptionsFromNode(
    selectedGrePeerNode,
    editGrePeerOuterIpDefault,
  );
  const editManualGrePeerInterfaceName = greProtocolString(selectedGreLocalEndpoint, "peer_interface_name");
  const editManualGrePeerTunnelIps = Array.isArray(selectedGreLocalEndpoint?.protocol_config?.peer_tunnel_ips)
    ? (selectedGreLocalEndpoint?.protocol_config.peer_tunnel_ips as unknown[]).map(String)
    : [];
  const selectedConfigIsManagedLink = selectedConfig?.source === "managed-node";
  const selectedConfigIsUnmanagedImport = selectedConfig?.source === "imported" && !selectedConfig.managed;
  const selectedNodeSupportsWgQuickImport = nodeSupportsWgQuickImport(selectedNode);
  const hasDeployDiff = Boolean(plan?.diff.trim());
  const selectedPeerNodeOptions = selectedNode
    ? nodes.filter((item) => item.id !== selectedNode.id && isNodeSelectable(item))
    : [];
  const selectedGrePeerNodeOptions = selectedNode
    ? nodes.filter((item) => item.id !== selectedNode.id && nodeSupportsGre(item))
    : [];
  const managedCreatePeerNodeOptions = managedCreateProtocol === "gre" ? selectedGrePeerNodeOptions : selectedPeerNodeOptions;
  const selectedManagedPeerNode = nodes.find((item) => item.id === managedPeerNodeId) || null;
  const udp2rawActive = middlewareType === "udp2raw";
  const mimicActive = middlewareType === "mimic";
  const selectedLocalEndpoints = selectedNode ? nodeEndpointOptions(selectedNode) : [];
  const selectedPeerEndpoints = selectedManagedPeerNode ? nodeEndpointOptions(selectedManagedPeerNode) : [];
  const managedGreLocalOuterIpOptions = greOuterIpOptionsFromNode(selectedNode);
  const managedGrePeerOuterIpOptions = greOuterIpOptionsFromNode(selectedManagedPeerNode);
  const managedGreLocalOuterIpDefault = managedGreLocalOuterIpOptions[0]?.value || "";
  const managedGrePeerOuterIpDefault = managedGrePeerOuterIpOptions[0]?.value || "";
  const selectedManagedLinkPeerNode = managedPeer
    ? nodes.find((node) => node.id === managedPeer.node_id) || null
    : null;
  const configNodesOnline = selectedNodeOnline
    && (!selectedConfigIsManagedLink || Boolean(selectedManagedLinkPeerNode && isNodeSelectable(selectedManagedLinkPeerNode)));
  // 判断指定操作 key 是否处于执行中。
  const actionPending = (key: string) => pendingActions.has(key);
  // 生成节点级操作的 pending key。
  const nodeActionKey = (nodeId: number | null | undefined, action: string) => `node:${nodeId || "none"}:${action}`;
  // 生成配置级操作的 pending key。
  const configActionKey = (configId: number | null | undefined, action: string) => `config:${configId || "none"}:${action}`;
  // 生成通用连接级操作的 pending key。
  const connectionActionKey = (connectionRef: string | null | undefined, action: string) => `connection:${connectionRef || "none"}:${action}`;
  // 生成链路监测操作的 pending key。
  const monitorActionKey = (targetId: number | string | null | undefined, action: string) => `monitor:${targetId || "none"}:${action}`;
  // 生成导入候选操作的 pending key。
  const candidateActionKey = (candidateId: number) => `candidate:${candidateId}:import`;
  const selectedConfigAnyTaskPending = selectedConfigId
    ? [
        "create-plan",
        "refresh-deployed",
        "start",
        "stop",
        "delete",
        "confirm-plan",
        "take-over",
        "save-config",
        "save-peer",
        "save-managed-link",
      ].some((action) => actionPending(configActionKey(selectedConfigId, action)))
    : false;
  const selectedManagedLinkPeerEndpoints = selectedManagedLinkPeerNode
    ? nodeEndpointOptions(selectedManagedLinkPeerNode)
    : [];
  const replaceLocalConfig = replaceLocalConfigId
    ? configs.find((item) => item.id === replaceLocalConfigId) || null
    : null;
  const replacePeerConfigOptions = peerNodeConfigs.filter((item) => item.source === "imported" && !item.managed);
  const replacePeerConfig = replacePeerConfigId
    ? replacePeerConfigOptions.find((item) => item.id === replacePeerConfigId) || null
    : null;
  const managedLocalEndpointOptions = endpointOptionsFrom(
    replacePeerConfig?.primary_peer_endpoint_host,
    selectedLocalEndpoints,
  );
  const managedPeerEndpointOptions = endpointOptionsFrom(
    replaceLocalConfig?.primary_peer_endpoint_host,
    selectedPeerEndpoints,
  );
  const managedLocalEndpointDefault = managedLocalEndpointOptions[0]?.value || "";
  const managedPeerEndpointDefault = managedPeerEndpointOptions[0]?.value || "";
  const managedLocalAllowedIpsDefault = (replaceLocalConfig?.primary_peer_allowed_ips?.length
    ? replaceLocalConfig.primary_peer_allowed_ips
    : replacePeerConfig?.tunnel_ips || []).join(", ");
  const managedPeerAllowedIpsDefault = (replacePeerConfig?.primary_peer_allowed_ips?.length
    ? replacePeerConfig.primary_peer_allowed_ips
    : replaceLocalConfig?.tunnel_ips || []).join(", ");
  const legacyDirectLink = managedLink?.middleware?.type !== "udp2raw" && managedLink?.local_endpoint_host === undefined;
  const editLocalEndpointDefault = (legacyDirectLink ? managedLink?.peer_peer.endpoint_host : managedLink?.local_endpoint_host) ?? "";
  const editPeerEndpointDefault = (legacyDirectLink ? managedLink?.local_peer.endpoint_host : managedLink?.peer_endpoint_host) ?? "";
  const editLocalEndpointOptions = endpointOptionsFrom(null, selectedLocalEndpoints, editLocalEndpointDefault);
  const editPeerEndpointOptions = endpointOptionsFrom(null, selectedManagedLinkPeerEndpoints, editPeerEndpointDefault);

  function navigate(view: NetworkView) {
    setMonitor(null);
    selectNodeId(null);
    setNetworkView(view);
    setTopologyFullscreenOpen(false);
    setPickedLinks([]);
  }

  function editNode(nodeId: number) {
    selectEditingNodeId(nodeId);
  }

  function showNode(node: NodeItem) {
    setTopologyFullscreenOpen(false);
    if (!isNodeSelectable(node)) {
      editNode(node.id);
      return;
    }
    setNetworkView("nodes");
    selectNodeId(node.id);
    selectConfigId(null);
    selectConnectionRef(null);
    clearPlan();
    setImportCandidatesExpanded(false);
  }

  function openTopologyNode(nodeId: number) {
    const node = nodes.find((item) => item.id === nodeId);
    if (node) showNode(node);
  }

  // 节点拖动结束后保存拓扑坐标。
  const handleTopologyNodeDragStop: OnNodeDrag = (_event, node) => {
    const nodeId = Number(node.id);
    const position = { x: node.position.x, y: node.position.y };
    const assertCurrent = authRequests.capture();
    setTopologyDraftPositions((current) => ({ ...current, [nodeId]: position }));
    void runAction(async () => {
      try {
        await topologyWrites.save(nodeId, async () => {
          assertCurrent();
          await saveTopologyPosition(nodeId, position.x, position.y);
        });
      } finally {
        setTopologyDraftPositions((current) => {
          if (current[nodeId] !== position) return current;
          const next = { ...current };
          delete next[nodeId];
          return next;
        });
      }
    });
  };

  // 拖动过程中先记录本地草稿坐标，减少刷新造成的回弹。
  const handleTopologyNodeDrag: OnNodeDrag = (_event, node) => {
    const nodeId = Number(node.id);
    setTopologyDraftPositions((current) => ({
      ...current,
      [nodeId]: { x: node.position.x, y: node.position.y },
    }));
  };

  function openTopologyEdge(data: TopologyDisplayEdge) {
    if (data.links.length > 1) setPickedLinks(data.links.map((link) => link.id));
    else openConnection(data.links[0] || data);
  }

  // 保留背景中的拓扑视口或监测筛选，只为当前弹窗读取所属节点的数据。
  function openConnection(link: TopologyEdge) {
    const side = preferredEnd(link, nodes, selectedNodeId);
    if (!side) {
      notify("info", "链路两端均未在线，暂时无法操作连接。");
      return;
    }
    setPickedLinks([]);
    selectNodeId(link[`${side}_node_id`]);
    if (link.protocol_type === "gre" && link.connection_ref) {
      selectConfigId(null);
      selectConnectionRef(link.connection_ref);
    } else {
      selectConnectionRef(null);
      selectConfigId(link[`${side}_interface_id`]);
    }
    clearPlan();
  }

  function openDirectionMonitor(link: TopologyEdge, side: Direction) {
    const id = link[`${side}_node_id`];
    const name = nodes.find((node) => node.id === id)?.name || `节点 #${id}`;
    setMonitor(monitorTarget(link.protocol_type, link[`${side}_interface_id`], id, name, link[`${side}_interface_name`]));
  }

  // 显示短暂 toast 消息。
  function notify(type: Toast["type"], text: string) {
    if (!text) return;
    // 右上角 toast 避免把所有消息堆在主页主流程里。
    const id = Date.now() + Math.random();
    setToasts((items) => [...items.filter((item) => item.type !== type || item.text !== text).slice(-2), { id, type, text }]);
    window.setTimeout(() => {
      setToasts((items) => items.filter((item) => item.id !== id));
    }, type === "error" ? 6000 : 3800);
  }

  // 重置受管连接创建表单的草稿状态。
  function resetManagedLinkDraft(overrides: { replaceLocalConfigId?: number | null } = {}) {
    setManagedCreateProtocol("wireguard");
    selectManagedPeerNodeId(null);
    setReplaceLocalConfigId(overrides.replaceLocalConfigId ?? null);
    setReplacePeerConfigId(null);
    setForceEndpointMismatch(false);
    setMiddleware(middlewareDraft());
  }

  // 关闭创建弹窗并清理手动与受管连接草稿。
  function closeCreateDialog() {
    setCreateDialog(null);
    setManualCreateProtocol("wireguard");
    resetManagedLinkDraft();
  }

  // 打开手动连接协议选择弹窗。
  function openManualCreateDialog() {
    setManualCreateProtocol("wireguard");
    setCreateDialog("external-protocol");
  }

  // 从协议选择弹窗进入对应的手动连接表单。
  function selectManualCreateProtocol(protocol: ManualCreateProtocol) {
    setManualCreateProtocol(protocol);
    setCreateDialog("external");
  }

  // 打开受管连接创建弹窗，并可预置接管本端配置。
  function openManagedCreateDialog(overrides: { replaceLocalConfigId?: number | null } = {}) {
    resetManagedLinkDraft(overrides);
    setCreateDialog(overrides.replaceLocalConfigId ? "managed" : "managed-protocol");
  }

  // 切换受管连接创建协议，并清理另一种协议专用的草稿状态。
  function switchManagedCreateProtocol(protocol: ManagedCreateProtocol) {
    setManagedCreateProtocol(protocol);
    selectManagedPeerNodeId(null);
    setReplacePeerConfigId(null);
    setForceEndpointMismatch(false);
    if (protocol === "gre") {
      setReplaceLocalConfigId(null);
      setMiddleware(middlewareDraft());
    }
  }

  // 从协议选择弹窗进入对应的受管连接创建表单。
  function selectManagedCreateProtocol(protocol: ManagedCreateProtocol) {
    switchManagedCreateProtocol(protocol);
    setCreateDialog("managed");
  }

  // 清空登录态和所有依赖登录的页面状态。
  function clearAuthenticatedState() {
    authRequests.invalidate();
    settingsRequestsRef.current.invalidate();
    pluginRequestsRef.current.invalidate();
    authEpochRef.current += 1;
    setAuthToken("");
    setCurrentUser(null);
    setSettings(null);
    setSettingsError("");
    setNodes([]);
    setLastSync(null);
    setSyncFailed(false);
    setPickedLinks([]);
    setNetworkView("overview");
    setTopology({ nodes: [], edges: [] });
    setTopologyDraftPositions({});
    topologyWrites.clear();
    portWrites.clear();
    selectNodeId(null);
    setConfigs([]);
    selectConfigId(null);
    setConnections([]);
    selectConnectionRef(null);
    setDeleteDialogOpen(false);
    setDeleteNodeConfig(false);
    setTopologyFullscreenOpen(false);
    setTopologyResetConfirmOpen(false);
    setImportCandidatesExpanded(false);
    setImportCandidates([]);
    clearPlan();
    setCreateDialog(null);
    setNodeCreateOpen(false);
    selectEditingNodeId(null);
    setAgentUpgradePlan(null);
    selectManagedPeerNodeId(null);
    setReplaceLocalConfigId(null);
    setReplacePeerConfigId(null);
    setForceEndpointMismatch(false);
    setMiddleware(middlewareDraft());
    setPeerNodeConfigs([]);
    setSettingsOpen(false);
    setNodePluginError("");
    setNodePluginDialogOpen(false);
    rememberBirdChanges(false);
    setMonitor(null);
    resetPendingActions();
    setToasts([]);
  }

  // 同步占用操作名，防止连续触发的事件在 React 更新禁用状态前重复提交。
  function holdActionPending(key: string) {
    pendingActionsRef.current.add(key);
    setPendingActions(new Set(pendingActionsRef.current));
  }

  function releaseActionPending(key: string) {
    pendingActionsRef.current.delete(key);
    setPendingActions(new Set(pendingActionsRef.current));
  }

  function resetPendingActions() {
    pendingActionsRef.current.clear();
    setPendingActions(new Set());
  }

  async function runAction(action: () => Promise<void>, key?: string) {
    const epoch = authEpochRef.current;
    if (key && pendingActionsRef.current.has(key)) return;
    if (key) holdActionPending(key);
    try {
      await action();
    } catch (error) {
      if (error instanceof StaleRequestError || authEpochRef.current !== epoch) return;
      if (error instanceof Error && error.message.startsWith("401:")) {
        clearAuthenticatedState();
        return;
      }
      notify("error", formatUserError(error));
    } finally {
      if (key && authEpochRef.current === epoch) releaseActionPending(key);
    }
  }

  // 处理登录表单提交。
  async function login(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = validateForm(event.currentTarget, loginFormRule);
    setLoginError("");
    let result: LoginResult;
    try {
      result = await api<LoginResult>("/api/auth/login", {
        method: "POST",
        skipAuth: true,
        body: JSON.stringify({
          username: form.get("username"),
          password: form.get("password"),
        }),
      });
    } catch (error) {
      if (error instanceof StaleRequestError) return;
      setLoginError(formatUserError(error).replace(/^401:\s*/, ""));
      return;
    }
    // 开启新的认证会话，使登录前仍在进行的公开品牌请求不能覆盖已认证状态。
    authRequests.invalidate();
    authEpochRef.current += 1;
    setAuthToken("cookie");
    resetPendingActions();
    setCurrentUser(result.username);
  }

  // 注销当前 Web 会话。
  async function logout() {
    await api<{ status: string }>("/api/auth/logout", { method: "POST" });
    clearAuthenticatedState();
  }

  function acceptSettings(data: ControllerSettings) {
    setSettings(data);
    setSettingsUsername(data.username || "pmman");
    setSiteTitle(data.site_title || DEFAULT_SITE_TITLE);
    setSiteLogoUrl(data.site_logo_url || DEFAULT_SITE_LOGO_URL);
    setSettingsError("");
  }

  // 加载失败时保留重试入口，避免把未读取的站点设置作为空表单提交。
  async function refreshSettings() {
    setSettingsError("");
    try {
      const data = await settingsRequestsRef.current.latest(() => api<ControllerSettings>("/api/settings"));
      if (data) acceptSettings(data);
    } catch (error) {
      if (!(error instanceof StaleRequestError)) setSettingsError(formatUserError(error));
    }
  }

  // 未登录时读取公开品牌配置。
  async function refreshBranding() {
    const epoch = authEpochRef.current;
    const data = await api<BrandingSettings>("/api/branding", { skipAuth: true });
    if (authEpochRef.current !== epoch) return;
    setSiteTitle(data.site_title || DEFAULT_SITE_TITLE);
    setSiteLogoUrl(data.site_logo_url || DEFAULT_SITE_LOGO_URL);
  }

  // 保存主控设置，必要时先上传 logo 文件。
  async function saveSettings(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const epoch = authEpochRef.current;
    settingsRequestsRef.current.invalidate();
    const assertCurrent = settingsRequestsRef.current.capture();
    const form = validateForm(event.currentTarget, settingsFormRule);
    const newPassword = String(form.get("new_password") || "");
    const logoFile = form.get("site_logo_file");
    let uploadedLogoUrl: string | null = null;
    if (logoFile instanceof File && logoFile.size > 0) {
      const logoSettings = await api<ControllerSettings>("/api/settings/logo", {
        method: "POST",
        headers: { "Content-Type": logoFile.type },
        body: logoFile,
      });
      assertCurrent();
      uploadedLogoUrl = logoSettings.site_logo_url || DEFAULT_SITE_LOGO_URL;
    }
    const payload: {
      controller_url: string;
      username: string;
      site_title: string;
      new_password?: string;
    } = {
      controller_url: String(form.get("controller_url") || "").trim(),
      username: String(form.get("username") || "").trim(),
      site_title: String(form.get("site_title") || "").trim() || DEFAULT_SITE_TITLE,
    };
    if (newPassword) {
      payload.new_password = newPassword;
    }
    const data = await api<ControllerSettings>("/api/settings", {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    assertCurrent();
    if (authEpochRef.current !== epoch) return;
    acceptSettings({ ...data, site_logo_url: uploadedLogoUrl || data.site_logo_url });
    setSettingsOpen(false);
    if (newPassword) {
      clearAuthenticatedState();
      notify("success", "账号已更新，请使用新凭据重新登录。");
      return;
    }
    setCurrentUser(data.username || currentUser);
    notify("success", "设置已保存。");
  }

  // 刷新节点列表。
  async function refreshNodes() {
    // 节点必须由用户主动点选，未在线的节点只开放设置。
    const epoch = authEpochRef.current;
    const data = await queries.nodes.latest(() => api<NodeItem[]>("/api/nodes"));
    if (!data || authEpochRef.current !== epoch) return;
    setNodes(data);
    const id = selectedNodeIdRef.current;
    if (id !== null && !data.some((node) => node.id === id)) {
      selectNodeId(null);
      setCreateDialog(null);
      setNetworkView("overview");
      notify("info", "所选节点已不在列表中。");
    }
  }

  // 轮询只更新服务端已确认的坐标。
  async function refreshTopology() {
    const epoch = authEpochRef.current;
    const data = await queries.topology.latest(() => api<TopologyResponse>("/api/topology"));
    if (!data || authEpochRef.current !== epoch) return;
    // React Flow 需要稳定的节点对象来保留边的键盘焦点和测量尺寸。
    setTopology((current) => ({
      nodes: JSON.stringify(current.nodes) === JSON.stringify(data.nodes) ? current.nodes : data.nodes,
      edges: JSON.stringify(current.edges) === JSON.stringify(data.edges) ? current.edges : data.edges,
    }));
  }

  // 请求 Agent 刷新当前 GRE 连接状态，供用户手动刷新时使用。
  async function requestSelectedGreStatusRefresh() {
    const connectionRef = selectedConnectionRefRef.current;
    if (!connectionRef || !connectionRef.startsWith("gre:")) return false;
    await api<ConnectionItem>(`/api/connections/${encodedConnectionRef(connectionRef)}/refresh-status`, { method: "POST" });
    return true;
  }

  // 在 GRE 任务下发后安排几次短延迟刷新，避免页面长时间停留在 changing。
  function scheduleGreConnectionRefresh(nodeId: number) {
    greRefreshTimersRef.current.forEach((timer) => window.clearTimeout(timer));
    greRefreshTimersRef.current = [];
    [1000, 2500, 4500, 7000].forEach((delay) => {
      const timer = window.setTimeout(() => {
        greRefreshTimersRef.current = greRefreshTimersRef.current.filter((item) => item !== timer);
        if (!isCurrentSelectedNode(nodeId)) return;
        void Promise.all([refreshConnections(nodeId), refreshTopology()]).catch((error) => notify("error", formatUserError(error)));
      }, delay);
      greRefreshTimersRef.current.push(timer);
    });
  }

  // 首页轮询只要刷新列表和运行状态，完整编辑内容在打开、保存或手动刷新时读取。
  async function refreshHome(options: { manual?: boolean } = {}) {
    const epoch = authEpochRef.current;
    if (!options.manual && homeRequest.current?.epoch === epoch) return;
    // 手动刷新可以取代旧轮询。只有本轮仍然有效时才能更新整页同步时间或错误提示。
    const current = { epoch };
    homeRequest.current = current;
    const isCurrent = () => authEpochRef.current === epoch && homeRequest.current === current;
    try {
      const nodeId = selectedNodeIdRef.current;
      const reads: Promise<unknown>[] = [refreshNodes(), refreshTopology()];
      if (nodeId) reads.push(refreshConfigs(nodeId), refreshConnections(nodeId));
      if (options.manual) {
        reads.push(refreshDetails());
        if (nodeId) reads.push(refreshImportCandidates(nodeId));
      }
      await Promise.all(reads);
      if (!isCurrent()) return;
      setLastSync(new Date());
      setSyncFailed(false);
      if (options.manual && nodeId && isCurrentSelectedNode(nodeId)) {
        const requested = await requestSelectedGreStatusRefresh();
        if (requested && isCurrent() && isCurrentSelectedNode(nodeId)) scheduleGreConnectionRefresh(nodeId);
      }
    } catch (error) {
      if (!isCurrent() || error instanceof StaleRequestError) return;
      setSyncFailed(true);
      throw error;
    } finally {
      if (homeRequest.current === current) homeRequest.current = null;
    }
  }

  // 保存单个拓扑节点位置。
  async function saveTopologyPosition(nodeId: number, x: number, y: number) {
    await api<NodeItem>(`/api/nodes/${nodeId}/topology-position`, {
      method: "PATCH",
      body: JSON.stringify({ x, y, locked: true }),
    });
    // 在保存之前发起的 GET 不能覆盖新坐标，正在拖动的位置由草稿单独展示。
    queries.topology.invalidate();
    setTopology((current) => ({
      ...current,
      nodes: current.nodes.map((node) =>
        node.id === nodeId
          ? { ...node, topology_x: x, topology_y: y, topology_locked: true }
          : node,
      ),
    }));
    setNodes((current) =>
      current.map((node) =>
        node.id === nodeId
          ? { ...node, topology_x: x, topology_y: y, topology_locked: true }
          : node,
      ),
    );
  }

  // 清空所有自定义拓扑位置并恢复自动布局。
  async function resetTopologyLayout() {
    const assertCurrent = authRequests.capture();
    await topologyWrites.flush();
    assertCurrent();
    const data = await api<TopologyResponse>("/api/topology/layout/reset", { method: "POST" });
    queries.topology.invalidate();
    setTopologyDraftPositions({});
    setLayoutResetVersion((version) => version + 1);
    setTopology(data);
    setNodes((current) =>
      current.map((node) => ({
        ...node,
        topology_x: null,
        topology_y: null,
        topology_locked: false,
      })),
    );
    setTopologyResetConfirmOpen(false);
    notify("success", "拓扑位置已还原为自动布局。");
  }

  // 刷新指定节点下的通用连接列表。
  async function refreshConnections(nodeId: number) {
    if (!isCurrentSelectedNode(nodeId)) return;
    const data = await queries.connections.latest(() => api<ConnectionItem[]>(`/api/nodes/${nodeId}/connections`))
      .catch((error) => {
        if (isCurrentSelectedNode(nodeId)) setConnectionsError(formatUserError(error));
        throw error;
      });
    if (!data || !isCurrentSelectedNode(nodeId)) return;
    setConnectionsError("");
    setConnections(data);
    setLoadingConnections(false);
    const currentConnectionRef = selectedConnectionRefRef.current;
    if (currentConnectionRef && !data.some((item) => item.connection_ref === currentConnectionRef)) {
      selectConnectionRef(null);
      notify("info", "该连接已不在节点列表中。");
    }
  }

  // 更新列表时按当前选择判断，用户在请求期间可能已切换配置。
  async function refreshConfigs(nodeId: number) {
    if (!isCurrentSelectedNode(nodeId)) return;
    const data = await queries.configs.latest(() => api<ConfigItem[]>(`/api/nodes/${nodeId}/wireguard/configs`))
      .catch((error) => {
        if (isCurrentSelectedNode(nodeId)) setConfigsError(formatUserError(error));
        throw error;
      });
    if (!data || !isCurrentSelectedNode(nodeId)) return;
    setConfigsError("");
    setConfigs(data);
    const id = selectedConfigIdRef.current;
    if (id && !data.some((item) => item.id === id)) {
      selectConfigId(null);
      notify("info", "该接口已不在节点列表中。");
    }
  }

  // 写入已成功时直接使用服务端返回的实体，后台刷新失败也不能提示用户重复创建。
  function acceptSavedConfig(item: ConfigItem) {
    queries.configs.invalidate();
    setConfigs((current) => [...current.filter((config) => config.id !== item.id), item].sort((a, b) => a.id - b.id));
    selectConfigId(item.id);
    void Promise.all([refreshConnections(item.node_id), refreshTopology()]).catch((error) => {
      if (isCurrentSelectedNode(item.node_id)) notify("error", formatUserError(error));
    });
  }

  // 读取对端节点可用于替换或导入的配置列表。
  async function refreshPeerNodeConfigs(nodeId: number) {
    const data = await queries.peerConfigs.latest(() => api<ConfigItem[]>(`/api/nodes/${nodeId}/wireguard/configs`));
    if (!data || managedPeerNodeIdRef.current !== nodeId) return;
    setPeerNodeConfigs(data);
  }

  // 刷新当前节点可用插件列表。
  async function refreshNodePlugins(nodeId: number) {
    const data = await api<NodePluginStatus[]>(`/api/nodes/${nodeId}/plugins`);
    if (!isCurrentSelectedNode(nodeId)) return;
    setNodePlugins(data);
  }

  // 触发节点插件 action，并轮询任务直到完成或超时。
  async function executeNodePluginAction(pluginType: string, action: string, payload: Record<string, unknown> = {}) {
    if (!selectedNodeId) return;
    const assertCurrent = pluginRequestsRef.current.capture();
    const nodeIdAtStart = selectedNodeId;
    try {
      const result = await api<NodePluginActionResult>(`/api/nodes/${nodeIdAtStart}/plugins/${pluginType}/${action}`, {
        method: "POST",
        body: JSON.stringify({ payload }),
      });
      assertCurrent();
      const task = await pollAgentTask(result.task_id, assertCurrent, { immediate: true });
      if (!task) {
        notify("info", "插件任务仍在执行，请稍后刷新节点状态。");
        return;
      }
      if (task.status !== "succeeded") {
        setNodePluginError(formatPluginTaskError(task, task.status === "cancelled" ? "插件任务已取消" : undefined));
      }
      return task;
    } catch (error) {
      if (error instanceof StaleRequestError) return;
      try { assertCurrent(); } catch { return; }
      if (error instanceof Error && error.message.startsWith("401:")) {
        throw error;
      }
      setNodePluginError(formatUserError(error));
    }
  }

  // 在存在未保存 BIRD 修改时询问是否放弃。
  function confirmDiscardBirdChanges(): boolean {
    if (!birdDirtyRef.current) return true;
    return window.confirm("当前 BIRD 配置有未保存修改，是否放弃这些修改？");
  }

  // 打开节点插件弹窗并初始化首个插件。
  function openNodePluginDialog() {
    if (nodePlugins.length === 0) return;
    pluginRequestsRef.current.invalidate();
    rememberBirdChanges(false);
    const preferredPlugin = nodePlugins.find((plugin) => plugin.type === "bird") || nodePlugins[0];
    setActiveNodePluginType(preferredPlugin.type);
    setNodePluginDialogOpen(true);
  }

  // 关闭节点插件弹窗，必要时提示放弃未保存修改。
  function closeNodePluginDialog() {
    if (!confirmDiscardBirdChanges()) return;
    pluginRequestsRef.current.invalidate();
    setNodePluginDialogOpen(false);
  }

  // 切换节点插件标签页，离开 BIRD 时保护未保存修改。
  function switchNodePluginTab(pluginType: string): boolean {
    if (pluginType === activeNodePluginType) return true;
    if (!confirmDiscardBirdChanges()) return false;
    pluginRequestsRef.current.invalidate();
    rememberBirdChanges(false);
    setActiveNodePluginType(pluginType);
    return true;
  }

  // 刷新节点上的 wg-quick 导入候选。
  async function refreshImportCandidates(nodeId: number) {
    // 刷新当前节点的 wg-quick 导入候选。
    if (!isCurrentSelectedNode(nodeId)) return;
    const data = await queries.candidates.latest(() => api<ImportCandidate[]>(`/api/nodes/${nodeId}/wireguard/import-candidates`));
    if (!data || !isCurrentSelectedNode(nodeId)) return;
    setImportCandidates(data);
  }

  useEffect(() => {
    // 处理全局认证过期事件，统一清理登录态。
    function handleAuthExpired() {
      clearAuthenticatedState();
    }

    window.addEventListener(AUTH_EXPIRED_EVENT, handleAuthExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, handleAuthExpired);
  }, []);

  useEffect(() => {
    // 页面启动时恢复登录态，未登录时只加载品牌信息。
    async function bootstrap() {
      if (!authToken) {
        await refreshBranding().catch(() => undefined);
        setAuthChecked(true);
        return;
      }
      try {
        const me = await api<{ authenticated: boolean; username: string | null }>("/api/auth/me");
        if (!me.authenticated) {
          clearAuthenticatedState();
          return;
        }
        setCurrentUser(me.username);
      } catch (error) {
        if (error instanceof StaleRequestError) return;
        clearAuthenticatedState();
        if (!(error instanceof Error && error.message.startsWith("401:"))) setLoginError(formatUserError(error));
        return;
      }
      setAuthChecked(true);
      // 已验证的会话不因单个视图暂时加载失败而退出。
      await Promise.all([refreshSettings(), refreshHome().catch(() => undefined)]);
    }
    void bootstrap();
  }, [authToken]);

  useEffect(() => {
    if (!authToken) return;
    return pollWhileVisible(() => {
      // 持续故障只显示一个可重试提示，避免每个周期重复堆叠通知。
      void refreshHome().catch(() => undefined);
    }, REFRESH_INTERVAL_MS);
  }, [selectedNodeId, selectedConfigId, selectedConnectionRef, authToken]);

  useEffect(() => () => {
    greRefreshTimersRef.current.forEach((timer) => window.clearTimeout(timer));
    greRefreshTimersRef.current = [];
  }, []);

  useEffect(() => {
    document.title = siteTitle || DEFAULT_SITE_TITLE;
  }, [siteTitle]);

  // 登录页和控制台共用同一主题。
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { window.localStorage.setItem(THEME_KEY, theme); } catch { /* 当前会话仍可切换主题。 */ }
  }, [theme]);

  useEffect(() => {
    if (managedPeerNodeId) {
      refreshPeerNodeConfigs(managedPeerNodeId).catch((error) => notify("error", formatUserError(error)));
    } else {
      setPeerNodeConfigs([]);
      setReplacePeerConfigId(null);
    }
  }, [managedPeerNodeId]);

  useEffect(() => {
    setImportCandidatesExpanded(false);
    setImportCandidates([]);
    setNodePlugins([]);
    setNodePluginDialogOpen(false);
    setActiveNodePluginType("");
    clearPlan();
    selectManagedPeerNodeId(null);
    if (!selectedNodeId) return;
    const onFailure = (error: unknown) => {
      if (isCurrentSelectedNode(selectedNodeId)) notify("error", formatUserError(error));
    };
    refreshConfigs(selectedNodeId).catch(onFailure);
    refreshConnections(selectedNodeId).catch(onFailure);
    if (networkView === "nodes") {
      refreshImportCandidates(selectedNodeId).catch(onFailure);
      refreshNodePlugins(selectedNodeId).catch(onFailure);
    }
  }, [selectedNodeId, networkView]);

  useEffect(() => {
    if (networkView !== "nodes" && selectedNodeId && !selectedConfigId && !selectedConnectionRef && !createDialog) selectNodeId(null);
  }, [networkView, selectedNodeId, selectedConfigId, selectedConnectionRef, createDialog]);

  useEffect(() => {
    if (networkView === "nodes" || !pickedLinks.length) return;
    if (!topology.edges.some((link) => pickedLinks.includes(link.id))) setPickedLinks([]);
  }, [networkView, pickedLinks, topology.edges]);

  useEffect(() => {
    if (networkView === "nodes" || selectedNodeId === null) {
      document.querySelector(".workspaceContent")?.scrollTo({ top: 0 });
    }
  }, [networkView, networkView === "nodes" ? selectedNodeId : null]);

  useEffect(() => {
    if (!nodePluginDialogOpen || nodePlugins.length === 0) return;
    if (birdHasUnsavedChanges) return;
    if (!activeNodePluginType || !nodePlugins.some((plugin) => plugin.type === activeNodePluginType)) {
      setActiveNodePluginType(nodePlugins[0].type);
    }
  }, [nodePluginDialogOpen, nodePlugins, activeNodePluginType, birdHasUnsavedChanges]);

  useEffect(() => {
    if (!birdHasUnsavedChanges) return;
    // 浏览器关闭或刷新前拦截未保存的 BIRD 修改。
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => window.removeEventListener("beforeunload", handleBeforeUnload);
  }, [birdHasUnsavedChanges]);

  useEffect(() => {
    if (!selectedConfigId || !selectedConfigIsManagedLink || !managedLink) {
      initializedManagedLinkDraftConfigIdRef.current = null;
      return;
    }
    const belongsToSelectedConfig =
      managedLink.local_interface.id === selectedConfigId || managedLink.peer_interface.id === selectedConfigId;
    if (!belongsToSelectedConfig || initializedManagedLinkDraftConfigIdRef.current === selectedConfigId) return;

    initializedManagedLinkDraftConfigIdRef.current = selectedConfigId;
    setMiddleware(middlewareDraft(managedLink.middleware));
  }, [selectedConfigId, selectedConfigIsManagedLink, managedLink]);

  useEffect(() => {
    if (!selectedNodeId || !selectedConfigId || !selectedNodeOnline) return;
    const configId = selectedConfigId;
    let cancelled = false;
    let inFlight = false;
    // POST 只会排队。由首页下一轮读取 Agent 结果，避免立即重读整个配置列表。
    async function refreshRuntimeStatus() {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        await api<ConfigItem>(`/api/wireguard/configs/${configId}/refresh-status`, { method: "POST" });
      } catch (error) {
        if (!cancelled) {
          notify("error", formatUserError(error));
        }
      } finally {
        inFlight = false;
      }
    }
    const stopPolling = pollWhileVisible(() => void refreshRuntimeStatus(), REFRESH_INTERVAL_MS, true);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [selectedNodeId, selectedConfigId, selectedNodeOnline]);

  function acceptEditedNode(updated: NodeItem) {
    if (editingNodeIdRef.current !== updated.id) return;
    queries.nodes.invalidate();
    setNodes((items) => items.map((item) => item.id === updated.id ? updated : item));
    void refreshTopology().catch((error) => notify("error", formatUserError(error)));
  }

  // 删除当前编辑的节点，并在删除当前节点时清理选中状态。
  async function deleteEditingNode(retirement?: { name: string; revision: string }) {
    if (!editingNode) return;
    const editingNodeIdAtStart = editingNode.id;
    const path = `/api/nodes/${editingNodeIdAtStart}`;
    if (retirement) {
      await api(`${path}/retirement`, { method: "POST", body: JSON.stringify(retirement) });
    } else {
      await api(path, { method: "DELETE" });
    }
    if (editingNodeIdRef.current !== editingNodeIdAtStart) return;
    if (selectedNodeIdRef.current === editingNodeIdAtStart) {
      navigate("overview");
      setImportCandidates([]);
    }
    selectEditingNodeId(null);
    setNodes((items) => items.filter((item) => item.id !== editingNodeIdAtStart));
    notify("success", retirement ? "离线节点已退役，原 Agent 令牌已失效。" : "节点已删除。");
    const selected = selectedNodeIdRef.current;
    const reads = [refreshNodes(), refreshTopology()];
    if (retirement && selected !== null) reads.push(refreshConfigs(selected), refreshConnections(selected));
    await Promise.all(reads);
  }

  // 刷新指定节点的 Agent 升级计划。
  async function refreshAgentUpgradePlan(nodeId: number = editingNodeId || 0) {
    if (!nodeId) return;
    const data = await queries.upgradePlan.latest(() => api<AgentUpgradePlan>(`/api/nodes/${nodeId}/agent/upgrade-plan`));
    if (!data || editingNodeIdRef.current !== nodeId) return;
    setAgentUpgradePlan(data);
  }

  // 复制 Agent 手动升级命令到剪贴板。
  async function copyAgentUpgradeCommand() {
    if (!agentUpgradePlan?.manual_command) {
      throw new Error("当前没有可用的手动升级命令");
    }
    await navigator.clipboard.writeText(agentUpgradePlan.manual_command);
    notify("success", "Agent 升级命令已复制。");
  }

  // 请求节点 Agent 执行自升级任务。
  async function requestAgentUpgrade() {
    if (!editingNode || !agentUpgradePlan) return;
    if (agentUpgradePlan.upgrade_mode !== "self_upgrade") {
      throw new Error(agentUpgradePlan.reason || "当前节点不能一键升级");
    }
    const nodeIdAtStart = editingNode.id;
    const targetVersionAtStart = agentUpgradePlan.target_version;
    const assertCurrent = queries.editorTasks.capture();
    const epoch = authEpochRef.current;
    const upgradeTaskKey = nodeActionKey(nodeIdAtStart, "agent-upgrade-task");
    holdActionPending(upgradeTaskKey);
    try {
      const result = await api<TaskRequestResult>(`/api/nodes/${nodeIdAtStart}/agent/upgrade`, {
        method: "POST",
        body: JSON.stringify({ target_version: targetVersionAtStart, force: false }),
      });
      assertCurrent();
      notify("success", translateApiDetail(result.message));
      await refreshAgentUpgradePlan(nodeIdAtStart);
      if (result.task_id) await followEditorTask(result.task_id, nodeIdAtStart, "Agent 升级", assertCurrent);
    } finally {
      if (epoch === authEpochRef.current) releaseActionPending(upgradeTaskKey);
    }
  }

  // 请求节点安装 mimic 中间层。
  async function requestMimicInstall() {
    if (!editingNode) return;
    const status = mimicPluginStatus(editingNode);
    if (!status.installable) {
      throw new Error(status.detail);
    }
    const nodeIdAtStart = editingNode.id;
    const assertCurrent = queries.editorTasks.capture();
    const result = await api<TaskRequestResult>(`/api/nodes/${nodeIdAtStart}/middleware/mimic/install`, {
      method: "POST",
    });
    assertCurrent();
    notify("success", translateApiDetail(result.message));
    if (result.task_id) await followEditorTask(result.task_id, nodeIdAtStart, "mimic 安装", assertCurrent);
  }

  async function followEditorTask(taskId: number, nodeId: number, action: "Agent 升级" | "mimic 安装", assertCurrent: () => void) {
    const task = await pollAgentTask(taskId, assertCurrent);
    if (!task) {
      notify("info", `${action}任务仍在进行，请稍后刷新节点状态。`);
      return;
    }
    if (task.status !== "succeeded") {
      notify("error", formatTaskResultForUser(task.result, action + (task.status === "cancelled" ? "已取消" : "失败")));
    } else if (action === "Agent 升级") {
      notify("success", "Agent 升级已暂存，等待服务重启后上报新版本。");
    } else if (task.result?.reboot_required) {
      notify("info", "mimic 已安装，但需要重启节点进入新内核后生效。");
    } else {
      notify("success", "mimic 安装任务完成，等待 Agent 心跳刷新能力。");
    }
    await Promise.all([refreshNodes(), action === "Agent 升级" && refreshAgentUpgradePlan(nodeId)]);
  }

  // 创建或修改 WireGuard 点对点配置的期望状态，不会立刻改动节点。
  async function saveConfig(event: React.FormEvent<HTMLFormElement>, mode: "create" | "update") {
    event.preventDefault();
    if (!selectedNodeId) return;
    const formElement = event.currentTarget;
    const form = validateForm(formElement, wireGuardConfigFormRule);
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能修改该节点的 WireGuard 配置");
    }
    const nodeIdAtStart = selectedNodeId;
    const configIdAtStart = selectedConfigId;
    if (mode === "update" && !configIdAtStart) return;
    const url = mode === "update"
      ? `/api/wireguard/configs/${configIdAtStart}`
      : `/api/nodes/${nodeIdAtStart}/wireguard/configs`;
    const item = await api<ConfigItem>(url, {
      method: mode === "update" ? "PATCH" : "POST",
      body: JSON.stringify(manualInterfacePayload(form, mode)),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart) || (mode === "update" && selectedConfigIdRef.current !== configIdAtStart)) return;
    clearPlan();
    if (mode === "update") {
      manualEdits.track("local", formElement, form);
      clearSubmittedKey(formElement, form, "private_key");
    }
    acceptSavedConfig(item);
    if (mode === "create") {
      setCreateDialog(null);
    }
    notify("success", mode === "update" ? "WireGuard 配置已保存。" : "WireGuard 配置已添加。");
  }

  // 在两个受管节点之间创建双方配置；密钥由后端调用 wg 自动生成。
  async function createManagedLink(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能创建受管节点连接");
    }
    const formElement = event.currentTarget;
    const form = validateForm(formElement, managedWireGuardFormRule, { middlewareType, requirePeerNode: true });
    const peerNodeId = Number(form.get("peer_node_id"));
    if (!peerNodeId || peerNodeId === selectedNodeId) {
      throw new Error("请选择另一个在线受管节点");
    }
    if (replaceLocalConfigId && !replacePeerConfigId) {
      throw new Error("请选择对端的导入配置覆盖项");
    }
    const nodeIdAtStart = selectedNodeId;
    const result = await api<{ local_interface: ConfigItem; peer_interface: ConfigItem }>(
      `/api/nodes/${nodeIdAtStart}/wireguard/managed-links`,
      {
        method: "POST",
        body: JSON.stringify({
          peer_node_id: peerNodeId,
          ...managedInterfacePayload(form, middlewareType),
          replace_local_interface_id: replaceLocalConfigId,
          replace_peer_interface_id: replacePeerConfigId,
          force_endpoint_mismatch: forceEndpointMismatch,
        }),
      },
    );
    if (!isCurrentSelectedNode(nodeIdAtStart)) return;
    formElement.reset();
    acceptSavedConfig(result.local_interface);
    clearPlan();
    selectManagedPeerNodeId(null);
    setReplaceLocalConfigId(null);
    setReplacePeerConfigId(null);
    setForceEndpointMismatch(false);
    setMiddleware(middlewareDraft());
    setManagedCreateProtocol("wireguard");
    setCreateDialog(null);
    notify("success", `已创建 ${result.local_interface.name} / ${result.peer_interface.name}，两端部署和开机自启任务已下发。`);
  }

  // 创建受管 GRE 连接，并让双方 Agent 部署后启动。
  async function createGreConnection(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedNodeId || !selectedNode) return;
    if (!nodeSupportsGre(selectedNode)) {
      throw new Error("当前节点尚未上报 GRE 能力，请确认系统支持 Linux iproute2 GRE 或 OpenWrt UCI GRE，并升级 Agent 后重试");
    }
    const formElement = event.currentTarget;
    const form = validateForm(formElement, managedGreCreateFormRule);
    const peerNodeId = Number(form.get("peer_node_id"));
    const peerNode = nodes.find((node) => node.id === peerNodeId) || null;
    if (!peerNode || peerNode.id === selectedNodeId) {
      throw new Error("请选择另一个支持 GRE 的在线节点");
    }
    if (!nodeSupportsGre(peerNode)) {
      throw new Error("对端节点尚未上报 GRE 能力，请确认系统支持 Linux iproute2 GRE 或 OpenWrt UCI GRE，并升级 Agent 后重试");
    }
    const commonPayload = managedGrePayload(form);
    if (ipVersion(commonPayload.local_outer_ip) === 6
      && (!nodeSupportsGreIpv6(selectedNode) || !nodeSupportsGreIpv6(peerNode))) {
      throw new Error("GRE over IPv6 需要双方节点升级到支持 IPv6 外层的 Agent");
    }
    const payload = {
      protocol_type: "gre",
      peer_node_id: peerNodeId,
      ...commonPayload,
    };
    const nodeIdAtStart = selectedNodeId;
    const connection = await api<ConnectionItem>(`/api/nodes/${nodeIdAtStart}/connections/managed`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart)) return;
    setCreateDialog(null);
    setManagedCreateProtocol("wireguard");
    selectManagedPeerNodeId(null);
    formElement.reset();
    selectConfigId(null);
    selectConnectionRef(connection.connection_ref);
    void Promise.all([refreshConnections(nodeIdAtStart), refreshTopology()]).catch((error) => notify("error", formatUserError(error)));
    scheduleGreConnectionRefresh(nodeIdAtStart);
    notify("success", `GRE 连接 ${connection.name} 已创建，双方部署和启动任务已下发。`);
  }

  // 创建仅由当前节点 Agent 管理的 GRE 连接，对端由用户自行维护。
  async function createManualGreConnection(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedNodeId || !selectedNode) return;
    if (!nodeSupportsGre(selectedNode)) {
      throw new Error("当前节点尚未上报 GRE 能力，请确认系统支持 Linux iproute2 GRE 或 OpenWrt UCI GRE，并升级 Agent 后重试");
    }
    const formElement = event.currentTarget;
    const payload = manualGrePayload(validateForm(formElement, manualGreFormRule));
    if (ipVersion(payload.outer_local_ip) === 6 && !nodeSupportsGreIpv6(selectedNode)) {
      throw new Error("GRE over IPv6 需要当前节点升级到支持 IPv6 外层的 Agent");
    }
    const nodeIdAtStart = selectedNodeId;
    const connection = await api<ConnectionItem>(`/api/nodes/${nodeIdAtStart}/connections/manual`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart)) return;
    formElement.reset();
    setCreateDialog(null);
    setManualCreateProtocol("wireguard");
    selectConfigId(null);
    selectConnectionRef(connection.connection_ref);
    void refreshConnections(nodeIdAtStart).catch((error) => notify("error", formatUserError(error)));
    scheduleGreConnectionRefresh(nodeIdAtStart);
    notify("success", `GRE 连接 ${connection.name} 已创建，本端部署和启动任务已下发。`);
  }

  // 保存 GRE 连接修改，并重新下发双方配置。
  async function saveGreConnection(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedGreConnection || !selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能修改 GRE 连接");
    }
    const form = validateForm(
      event.currentTarget,
      selectedGreIsManual ? manualGreFormRule : managedGreFormRule,
    );
    const manualPayload = selectedGreIsManual ? manualGrePayload(form) : null;
    const managedPayload = selectedGreIsManual ? null : managedGrePayload(form);
    const payload = manualPayload || managedPayload;
    if (!payload) return;
    const outerIpVersion = ipVersion(manualPayload?.outer_local_ip || managedPayload?.local_outer_ip || "");
    if (outerIpVersion === 6) {
      const endpointNodes = selectedGreConnection.endpoints
        .map((endpoint) => nodes.find((node) => node.id === endpoint.node_id) || null);
      if (endpointNodes.some((node) => !nodeSupportsGreIpv6(node))) {
        throw new Error("GRE over IPv6 需要连接中的节点升级到支持 IPv6 外层的 Agent");
      }
    }
    const nodeIdAtStart = selectedNodeId;
    const connectionRefAtStart = selectedGreConnection.connection_ref;
    const updatePath = selectedGreIsManual
      ? `/api/connections/${encodedConnectionRef(selectedGreConnection.connection_ref)}/manual`
      : `/api/connections/${encodedConnectionRef(selectedGreConnection.connection_ref)}`;
    await api<ConnectionItem>(updatePath, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConnectionRefRef.current !== connectionRefAtStart) return;
    await Promise.all([refreshConnections(nodeIdAtStart), refreshTopology()]);
    scheduleGreConnectionRefresh(nodeIdAtStart);
    notify("success", selectedGreIsManual ? "GRE 连接已保存，并已重新下发本端配置。" : "GRE 连接已保存，并已重新下发双方配置。");
  }

  // 启动当前选中的 GRE 连接。
  async function startSelectedGreConnection() {
    if (!selectedGreConnection || !selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能启动 GRE 连接");
    }
    const nodeIdAtStart = selectedNodeId;
    const connectionRefAtStart = selectedGreConnection.connection_ref;
    await api<ConnectionItem>(`/api/connections/${encodedConnectionRef(connectionRefAtStart)}/start`, { method: "POST" });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConnectionRefRef.current !== connectionRefAtStart) return;
    await Promise.all([refreshConnections(nodeIdAtStart), refreshTopology()]);
    scheduleGreConnectionRefresh(nodeIdAtStart);
    notify("success", selectedGreIsManual ? "GRE 启动任务已创建，等待本端 Agent 执行。" : "GRE 启动任务已创建，等待双方 Agent 执行。");
  }

  // 断开当前选中的 GRE 连接。
  async function stopSelectedGreConnection() {
    if (!selectedGreConnection || !selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能断开 GRE 连接");
    }
    const nodeIdAtStart = selectedNodeId;
    const connectionRefAtStart = selectedGreConnection.connection_ref;
    await api<ConnectionItem>(`/api/connections/${encodedConnectionRef(connectionRefAtStart)}/stop`, { method: "POST" });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConnectionRefRef.current !== connectionRefAtStart) return;
    await Promise.all([refreshConnections(nodeIdAtStart), refreshTopology()]);
    scheduleGreConnectionRefresh(nodeIdAtStart);
    notify("success", selectedGreIsManual ? "GRE 断开任务已创建，等待本端 Agent 执行。" : "GRE 断开任务已创建，等待双方 Agent 执行。");
  }

  // 删除当前选中的 GRE 连接，并清理双方节点上的 GRE 配置。
  async function deleteSelectedGreConnection() {
    if (!selectedGreConnection || !selectedNodeId) return;
    if (!window.confirm(`确认删除 GRE 连接 ${selectedGreConnection.name}？系统会下发${selectedGreIsManual ? "本端" : "双方"}清理任务。`)) return;
    const nodeIdAtStart = selectedNodeId;
    const connectionRefAtStart = selectedGreConnection.connection_ref;
    await api<{ status: string }>(`/api/connections/${encodedConnectionRef(connectionRefAtStart)}`, { method: "DELETE" });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConnectionRefRef.current !== connectionRefAtStart) return;
    selectConnectionRef(null);
    await Promise.all([refreshConnections(nodeIdAtStart), refreshTopology()]);
    notify("success", `GRE 连接记录已删除，${selectedGreIsManual ? "本端" : "双方"}清理任务已下发。`);
  }

  // 设置唯一对端后仍需生成并确认 Change Plan 才会部署。
  async function savePeer(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedConfigId || !detailsReady || selectedConfigIsManagedLink) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能保存或部署对端配置");
    }
    const formElement = event.currentTarget;
    const form = validateForm(formElement, wireGuardPeerFormRule);
    const configIdAtStart = selectedConfigId;
    const updated = await api<PeerItem>(`/api/wireguard/configs/${configIdAtStart}/peer`, {
      method: "PUT",
      body: JSON.stringify(manualPeerPayload(form)),
    });
    if (selectedConfigIdRef.current !== configIdAtStart) return;
    clearPlan();
    manualEdits.track("peer", formElement, form);
    clearSubmittedKey(formElement, form, "preshared_key");
    acceptPeer(updated);
    if (selectedNodeId && selectedConfigIdRef.current === configIdAtStart) {
      await refreshConfigs(selectedNodeId);
    }
    notify("success", "对端已保存；生成并确认部署计划后才会下发到 Agent。");
  }

  // 保存受管连接双方配置，并直接下发双方部署任务。
  async function saveManagedLink(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedConfigId || !selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能修改受管连接");
    }
    const element = event.currentTarget;
    const form = validateForm(element, managedWireGuardFormRule, { middlewareType, requirePeerNode: false });
    const configId = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    const updated = await api<ManagedLink>(`/api/wireguard/configs/${configId}/managed-link`, {
      method: "PATCH",
      body: JSON.stringify(managedInterfacePayload(form, middlewareType)),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConfigIdRef.current !== configId) return;
    clearSubmittedKey(element, form, "udp2raw_password");
    acceptManagedLink(updated);
    acceptSavedConfig(updated.local_interface);
    notify("success", "受管连接已保存，并已直接下发双方配置。");
  }

  // 生成部署计划，前端必须展示 diff 并由用户确认后才会创建 Agent 任务。
  async function createApplyPlan() {
    if (!selectedConfigId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能生成部署计划");
    }
    const configIdAtStart = selectedConfigId;
    const data = await requestPlan(`/api/wireguard/configs/${configIdAtStart}/plan-apply`);
    if (!data.diff.trim()) {
      notify("info", selectedConfig?.source === "imported" && !selectedConfig.managed
        ? "导入配置已使用节点现有 wg-quick 文件作为基线，无需重新下发。"
        : "当前配置与已部署配置一致，无需下发。");
    }
  }

  // 请求 Agent 读取节点上的当前配置，下一次部署计划会以此作为 diff 基线。
  async function refreshDeployedConfig() {
    if (!selectedConfigId || !selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能同步节点配置");
    }
    const configIdAtStart = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    await api<ConfigItem>(`/api/wireguard/configs/${configIdAtStart}/refresh-deployed`, { method: "POST" });
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConfigIdRef.current !== configIdAtStart) return;
    clearPlan();
    await refreshConfigs(nodeIdAtStart);
    notify("success", "已创建同步任务；稍后再次生成部署计划会使用节点当前配置作为基线。");
  }

  // 启动已部署的 WireGuard 接口。
  async function startSelectedConfig() {
    if (!selectedConfigId || !selectedNodeId) return;
    if (!configNodesOnline) {
      throw new Error("Agent 离线，不能启动 WireGuard 连接");
    }
    const configIdAtStart = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    const managedAtStart = selectedConfigIsManagedLink;
    if (managedAtStart) {
      await api<ManagedLink>(`/api/wireguard/configs/${configIdAtStart}/managed-link/start`, { method: "POST" });
    } else {
      await api<ConfigItem>(`/api/wireguard/configs/${configIdAtStart}/start`, { method: "POST" });
    }
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConfigIdRef.current !== configIdAtStart) return;
    await Promise.all([refreshConfigs(nodeIdAtStart), ...(managedAtStart ? [refreshConnections(nodeIdAtStart)] : [])]);
    notify("success", managedAtStart ? "已创建双方启动任务，等待 Agent 执行。" : isConfigRunning ? "WireGuard 连接已经是已连接状态。" : "启动任务已创建，等待 Agent 执行。");
  }

  // 断开 WireGuard 接口；删除配置前必须先完成这一步。
  async function stopSelectedConfig() {
    if (!selectedConfigId || !selectedNodeId) return;
    if (!configNodesOnline) {
      throw new Error("Agent 离线，不能断开 WireGuard 连接");
    }
    const configIdAtStart = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    const managedAtStart = selectedConfigIsManagedLink;
    if (managedAtStart) {
      await api<ManagedLink>(`/api/wireguard/configs/${configIdAtStart}/managed-link/stop`, { method: "POST" });
    } else {
      await api<ConfigItem>(`/api/wireguard/configs/${configIdAtStart}/stop`, { method: "POST" });
    }
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConfigIdRef.current !== configIdAtStart) return;
    await Promise.all([refreshConfigs(nodeIdAtStart), ...(managedAtStart ? [refreshConnections(nodeIdAtStart)] : [])]);
    notify("success", managedAtStart ? "已创建双方断开任务，等待 Agent 执行。" : isConfigStopped ? "WireGuard 连接已经是已断开状态。" : "断开任务已创建，等待 Agent 执行。");
  }

  // 打开删除确认弹窗，并在需要触碰节点时检查在线和停止状态。
  async function openDeleteDialog() {
    if (!selectedConfigId || !selectedNodeId || !selectedConfig) return;
    if (!selectedConfigIsUnmanagedImport && !configNodesOnline) {
      throw new Error("Agent 离线，不能删除 WireGuard 配置");
    }
    if (!selectedConfigIsUnmanagedImport && !isConfigStopped) {
      throw new Error("删除前必须先断开对应 WireGuard 连接");
    }
    setDeleteNodeConfig(false);
    setDeleteDialogOpen(true);
  }

  // 默认只删除 Link42 记录；用户勾选后才同步删除节点配置和服务。
  async function deleteSelectedConfig() {
    if (!selectedConfigId || !selectedNodeId || !selectedConfig) return;
    const configIdAtStart = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    const managedAtStart = selectedConfigIsManagedLink;
    const importedAtStart = selectedConfigIsUnmanagedImport;
    const deleteNodeConfigAtStart = deleteNodeConfig;
    const query = deleteNodeConfigAtStart ? "?delete_node_config=true" : "";
    if (managedAtStart) {
      await api<{ status: string }>(`/api/wireguard/configs/${configIdAtStart}/managed-link${query}`, { method: "DELETE" });
    } else {
      await api<{ status: string }>(`/api/wireguard/configs/${configIdAtStart}${query}`, { method: "DELETE" });
    }
    if (!isCurrentSelectedNode(nodeIdAtStart) || selectedConfigIdRef.current !== configIdAtStart) return;
    setDeleteDialogOpen(false);
    setDeleteNodeConfig(false);
    selectConfigId(null);
    clearPlan();
    await refreshConfigs(nodeIdAtStart);
    await refreshImportCandidates(nodeIdAtStart);
    notify("success", managedAtStart
      ? (deleteNodeConfigAtStart ? "受管连接双方记录已删除，并已下发节点配置清理任务。" : "受管连接双方记录已删除，节点配置已保留。")
      : importedAtStart
        ? "导入观察记录已删除，节点原始配置文件未改动。"
        : (deleteNodeConfigAtStart ? "WireGuard 记录已删除，并已下发节点配置清理任务。" : "WireGuard 记录已删除，节点配置已保留。"));
  }

  // 确认计划会创建 Agent 任务，是配置下发前的安全闸门。
  async function confirmPlan() {
    if (!plan) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能确认部署计划");
    }
    if (!hasDeployDiff) {
      throw new Error("本次没有需要下发的配置变化");
    }
    await requestPlan(`/api/change-plans/${plan.id}/confirm`, plan.id);
    notify("success", "部署任务已创建，等待 Agent 拉取执行。");
  }

  // 请求 Agent 扫描现有 wg-quick 配置；扫描不需要用户审 diff，直接创建任务。
  async function requestImportScan() {
    if (!selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能扫描节点配置");
    }
    const nodeIdAtStart = selectedNodeId;
    const assertCurrent = queries.nodeTasks.capture();
    const data = await api<TaskRequestResult>(`/api/nodes/${nodeIdAtStart}/wireguard/import-scan`, {
      method: "POST",
    });
    assertCurrent();
    setImportCandidatesExpanded(true);
    if (data.task_id) {
      notify("info", data.status === "pending" ? "扫描任务已创建，等待 Agent 执行。" : "扫描任务已在执行，正在等待结果。");
      const task = await pollAgentTask(data.task_id, assertCurrent, { attempts: 30, intervalMs: 1000 });
      if (!task) {
        notify("info", "扫描任务仍在执行，请稍后刷新查看。");
        return;
      }
      if (task.status !== "succeeded") {
        notify("error", formatTaskResultForUser(task.result, task.status === "cancelled" ? "扫描已取消" : "扫描失败"));
        return;
      }
      if (task.result?.partial === true) {
        notify("info", "本次扫描只返回部分文件，未重新读取的候选已保留，请检查节点文件后重试。");
      } else {
        notify("success", "扫描完成，已刷新 wg-quick 候选。");
      }
    }
    await refreshImportCandidates(nodeIdAtStart);
  }

  // 导入候选只会写入数据库，默认仍是 unmanaged，不会覆盖节点配置。
  async function importCandidate(candidateId: number) {
    if (!selectedNodeId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能导入节点配置");
    }
    const nodeIdAtStart = selectedNodeId;
    const item = await api<ConfigItem>(`/api/nodes/${nodeIdAtStart}/wireguard/import`, {
      method: "POST",
      body: JSON.stringify({ candidate_id: candidateId }),
    });
    if (!isCurrentSelectedNode(nodeIdAtStart)) return;
    notify("success", `已导入 ${item.name}，当前仍未接管管理。`);
    acceptSavedConfig(item);
    await refreshImportCandidates(nodeIdAtStart);
  }

  // 接管导入接口会生成计划；只有确认计划后才会备份并写入节点配置。
  async function takeOverConfig() {
    if (!selectedConfigId) return;
    if (!selectedNodeOnline) {
      throw new Error("Agent 离线，不能接管配置");
    }
    const configIdAtStart = selectedConfigId;
    const nodeIdAtStart = selectedNodeId;
    const data = await requestPlan(`/api/wireguard/configs/${configIdAtStart}/take-over`);
    if (nodeIdAtStart) {
      await refreshConfigs(nodeIdAtStart);
    }
    if (!data.diff.trim()) {
      notify("success", "已接管现有 wg-quick 配置，未重写节点文件。");
    }
  }

  // 渲染普通或全屏模式下复用的拓扑画布。
  function renderTopologyCanvas(extraClassName = "") {
    if (topology.nodes.length === 0) {
      return <div className="empty">创建节点和受管连接后会显示拓扑。</div>;
    }
    return (
      <AsyncPanel name="网络拓扑">
        <TopologyCanvas
          topology={topology}
          resetVersion={layoutResetVersion}
          theme={theme}
          extraClassName={extraClassName}
          topologyDraftPositions={topologyDraftPositions}
          openTopologyNode={openTopologyNode}
          openTopologyEdge={openTopologyEdge}
          handleTopologyNodeDrag={handleTopologyNodeDrag}
          handleTopologyNodeDragStop={handleTopologyNodeDragStop}
        />
      </AsyncPanel>
    );
  }

  const branding = { title: siteTitle || DEFAULT_SITE_TITLE, logo: siteLogoUrl || DEFAULT_SITE_LOGO_URL };
  const toggleTheme = () => setTheme((value) => value === "dark" ? "light" : "dark");
  const notifications = <ToastStack items={toasts} dismiss={(id) => setToasts((items) => items.filter((item) => item.id !== id))} />;

  if (!authChecked) {
    return <main className="bootScreen" role="status"><SiteLogo logo={branding.logo} /><span>正在连接主控…</span></main>;
  }

  if (!authToken) {
    return (
      <>
        <LoginScreen branding={branding} username={settingsUsername} pending={actionPending("auth:login")}
          error={loginError} clearError={() => setLoginError("")} theme={theme} toggleTheme={toggleTheme}
          submit={(event) => void runAction(() => login(event), "auth:login")} />
        {notifications}
      </>
    );
  }

  const refresh = () => void runAction(() => refreshHome({ manual: true }), "home:refresh");
  const syncIssue = syncFailed && (
    <div className="syncIssue" role="alert">
      <span>{lastSync ? "刷新失败，当前数据可能已过期。" : "暂时无法读取网络数据，请检查主控连接。"}</span>
      <button type="button" className="textButton" disabled={actionPending("home:refresh")} onClick={refresh}>
        <RefreshCw size={14} />重试
      </button>
    </div>
  );
  const canResetLayout = !actionPending("topology:reset") && (Object.keys(topologyDraftPositions).length > 0 ||
    topology.nodes.some((node) => node.topology_locked || node.topology_x !== null || node.topology_y !== null));
  const viewingNode = networkView === "nodes" && selectedNode;
  const pendingConnection = (selectedConfigId !== null && !selectedConfig) || (selectedConnectionRef !== null && !selectedGreConnection);
  const connectionReadError = selectedConfigId !== null ? configsError : connectionsError;
  const selectedLinks = pickedLinks.length ? topology.edges.filter((link) => pickedLinks.includes(link.id)) : [];
  return (
    <div className="app">
      <ConsoleHeader branding={branding} user={currentUser || settingsUsername} view={networkView} onNavigate={navigate}
        nodeName={viewingNode ? selectedNode.name : undefined}
        theme={theme} toggleTheme={toggleTheme}
        onSettings={() => setSettingsOpen(true)} onRefresh={refresh} onLogout={() => void runAction(logout, "auth:logout")}
        refreshing={actionPending("home:refresh")} lastSync={lastSync} syncFailed={syncFailed} />
      {notifications}

      {topologyFullscreenOpen && (
        <div className="modalBackdrop topologyFullscreenBackdrop" role="presentation">
          <section className="modalPanel topologyFullscreenModal" role="dialog" aria-modal="true" aria-labelledby="topology-fullscreen-title">
            <header className="modalHeader topologyFullscreenHeader">
              <div>
                <h2 id="topology-fullscreen-title"><GitBranch size={18} /> 拓扑图</h2>
                <p className="muted">{topology.nodes.length} 个节点 / {topology.edges.length} 条链路；拖动节点可保存位置。</p>
              </div>
              <TopologyLegend />
              <div className="topologyToolbar">
                <button
                  className="secondary"
                  type="button"
                  disabled={!canResetLayout}
                  onClick={() => setTopologyResetConfirmOpen(true)}
                >
                  <RefreshCw size={16} /> {actionPending("topology:reset") ? "还原中" : "还原拓扑"}
                </button>
                <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={() => setTopologyFullscreenOpen(false)} title="关闭">
                  <X size={18} />
                </button>
              </div>
            </header>
            {renderTopologyCanvas("topologyCanvasFullscreen")}
          </section>
        </div>
      )}

      {selectedLinks.length > 0 && (
        <LinkPicker nodes={nodeMap(topology.nodes)} edges={selectedLinks}
          configure={openConnection} close={() => setPickedLinks([])} />
      )}

      {topologyResetConfirmOpen && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel compactModal" role="dialog" aria-modal="true" aria-labelledby="topology-reset-title">
            <header className="modalHeader">
              <div>
                <h2 id="topology-reset-title"><RefreshCw size={18} /> 还原拓扑</h2>
                <p className="muted">这会清空所有节点的自定义拓扑位置，并重新使用自动布局。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={() => setTopologyResetConfirmOpen(false)} disabled={actionPending("topology:reset")}>
                <X size={18} />
              </button>
            </header>
            <div className="actionRow">
              <button type="button" className="secondary" onClick={() => setTopologyResetConfirmOpen(false)} disabled={actionPending("topology:reset")}>取消</button>
              <button type="button" className="danger" disabled={actionPending("topology:reset")} onClick={() => void runAction(resetTopologyLayout, "topology:reset")}>
                <RefreshCw size={16} /> {actionPending("topology:reset") ? "还原中" : "确认还原"}
              </button>
            </div>
          </section>
        </div>
      )}

      {nodePluginDialogOpen && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel nodePluginModal" role="dialog" aria-modal="true" aria-labelledby="node-plugin-title">
            <header className="modalHeader">
              <div>
                <h2 id="node-plugin-title"><Plug size={18} /> 节点插件</h2>
                <p className="muted">{selectedNode.name} / {selectedNodeOnline ? "在线" : "离线"}</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={closeNodePluginDialog} title="关闭">
                <X size={18} />
              </button>
            </header>

            <div className="nodePluginTabs" role="tablist" aria-label="节点插件">
              {nodePlugins.map((plugin) => (
                <button
                  key={plugin.type}
                  type="button"
                  role="tab"
                  id={`node-plugin-tab-${plugin.type}`}
                  className={plugin.type === activeNodePlugin?.type ? "nodePluginTab active" : "nodePluginTab"}
                  aria-selected={plugin.type === activeNodePlugin?.type}
                  aria-controls={`node-plugin-panel-${plugin.type}`}
                  tabIndex={plugin.type === activeNodePlugin?.type ? 0 : -1}
                  onKeyDown={(event) => {
                    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
                    event.preventDefault();
                    const currentIndex = nodePlugins.findIndex((item) => item.type === plugin.type);
                    if (currentIndex < 0) return;
                    const nextIndex = event.key === 'Home'
                      ? 0
                      : event.key === 'End'
                        ? nodePlugins.length - 1
                        : (currentIndex + (event.key === 'ArrowRight' ? 1 : -1) + nodePlugins.length) % nodePlugins.length;
                    const nextPlugin = nodePlugins[nextIndex];
                    if (switchNodePluginTab(nextPlugin.type)) {
                      window.setTimeout(() => document.getElementById(`node-plugin-tab-${nextPlugin.type}`)?.focus(), 0);
                    }
                  }}
                  onClick={() => switchNodePluginTab(plugin.type)}
                >
                  <span>{plugin.display_name}</span>
                  <small className={plugin.available ? "available" : undefined}>{plugin.available ? "可用" : "不可用"}</small>
                </button>
              ))}
            </div>

            {activeNodePlugin && (
              <div
                id={`node-plugin-panel-${activeNodePlugin.type}`}
                role="tabpanel"
                tabIndex={0}
                aria-labelledby={`node-plugin-tab-${activeNodePlugin.type}`}
              >
                {!activeNodePlugin.available && (
                  <div className="empty">
                    {!activeNodePlugin.version_supported
                      ? `Agent 版本过低：当前 ${activeNodePlugin.agent_version || "未知"}，需要 ${activeNodePlugin.min_agent_version} 或更高。`
                      : `缺少能力：${activeNodePlugin.missing_capabilities.join(", ") || "未知"}；可能需要升级 Agent。`}
                  </div>
                )}

                {activeNodePlugin.type === "bird" && (
                  <AsyncPanel name="BIRD 配置">
                    <BirdPanel
                      key={selectedNode.id}
                      available={activeNodePlugin.available && selectedNodeOnline}
                      theme={theme}
                      execute={(action, payload) => executeNodePluginAction("bird", action, payload)}
                      notify={notify}
                      showError={setNodePluginError}
                      onDirtyChange={rememberBirdChanges}
                    />
                  </AsyncPanel>
                )}

                {activeNodePlugin.type === "port-inventory" && (
                  <AsyncPanel name="端口台账">
                    <PortInventoryPanel
                      key={selectedNode.id}
                      nodeId={selectedNode.id}
                      writes={portWrites}
                      available={activeNodePlugin.available && selectedNodeOnline}
                      execute={(payload) => executeNodePluginAction("port-inventory", "scan", payload)}
                      notify={notify}
                      runAction={runAction}
                      actionPending={actionPending}
                    />
                  </AsyncPanel>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {nodePluginError && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel compactModal" role="dialog" aria-modal="true" aria-labelledby="node-plugin-error-title">
            <header className="modalHeader">
              <div>
                <h2 id="node-plugin-error-title"><X size={18} /> 插件执行失败</h2>
                <p className="muted">请根据错误信息调整配置后重试。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={() => setNodePluginError("")} title="关闭">
                <X size={18} />
              </button>
            </header>
            <pre className="errorDetail">{nodePluginError}</pre>
            <div className="actionRow">
              <button type="button" onClick={() => setNodePluginError("")}>知道了</button>
            </div>
          </section>
        </div>
      )}

      {settingsOpen && (
        <SettingsDialog branding={branding} username={settingsUsername} controllerUrl={controllerUrl}
          ready={settings !== null} error={settingsError} retry={() => void refreshSettings()}
          saving={actionPending("settings:save")} updatingToken={actionPending("settings:token")}
          save={(event) => void runAction(() => saveSettings(event), "settings:save")}
          submitToken={(request) => void runAction(request, "settings:token")}
          notify={notify} close={() => setSettingsOpen(false)} />
      )}

      {nodeCreateOpen && (
        <NodeCreateDialog
          controllerUrl={controllerUrl}
          pending={actionPending("node:create")}
          notify={notify}
          submit={(work) => runAction(work, "node:create")}
          close={() => setNodeCreateOpen(false)}
          onCreated={async (node) => {
            navigate("overview");
            setNodes((current) => [...current.filter((item) => item.id !== node.id), node]);
            await Promise.all([refreshNodes(), refreshTopology()]);
          }}
        />
      )}

      {editingNode && (
        <NodeSettingsDialog key={editingNode.id} node={editingNode} plan={agentUpgradePlan} controllerUrl={controllerUrl}
          pending={(action) => actionPending(nodeActionKey(editingNode.id, action))}
          run={(action, request) => void runAction(request, nodeActionKey(editingNode.id, action))}
          saved={acceptEditedNode} remove={deleteEditingNode} upgrade={requestAgentUpgrade}
          refreshPlan={() => refreshAgentUpgradePlan(editingNode.id)} copyCommand={copyAgentUpgradeCommand}
          installMimic={requestMimicInstall} notify={notify} close={() => selectEditingNodeId(null)} />
      )}

      {createDialog === "external-protocol" && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel protocolSelectModal" role="dialog" aria-modal="true" aria-labelledby="manual-protocol-title">
            <header className="modalHeader">
              <div>
                <h2 id="manual-protocol-title"><Plus size={18} /> 选择连接协议</h2>
                <p className="muted">手动连接只管理当前节点，对端配置由用户自行维护。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={closeCreateDialog}>
                <X size={18} />
              </button>
            </header>
            <div className="protocolChoice protocolChoiceModal" role="group" aria-label="连接协议">
              <button
                type="button"
                className="protocolCard"
                onClick={() => selectManualCreateProtocol("wireguard")}
                disabled={!selectedNodeOnline}
              >
                <span className="protocolCardIcon"><ShieldCheck size={22} /></span>
                <span className="protocolCardBody">
                  <span className="protocolCardTitle"><strong>WireGuard</strong><em>加密</em></span>
                  <small>创建当前节点的 WireGuard 配置和唯一 Peer，对端可以不由 Link42 管理。</small>
                  <span className="protocolCardMeta">部署前生成并确认变更计划</span>
                </span>
              </button>
              <button
                type="button"
                className="protocolCard"
                onClick={() => selectManualCreateProtocol("gre")}
                disabled={!nodeSupportsGre(selectedNode)}
              >
                <span className="protocolCardIcon"><Network size={22} /></span>
                <span className="protocolCardBody">
                  <span className="protocolCardTitle"><strong>GRE</strong><em>双栈外层</em></span>
                  <small>只在当前节点创建 GRE，适合对端是路由器、云主机或其它非受管设备。</small>
                  <span className="protocolCardMeta">创建后直接部署并启动本端</span>
                </span>
              </button>
            </div>
            {!nodeSupportsGre(selectedNode) && (
              <p className="protocolChoiceHint">当前节点 Agent 尚未上报 GRE 能力，暂时只能创建 WireGuard。</p>
            )}
          </section>
        </div>
      )}

      {createDialog === "external" && manualCreateProtocol === "wireguard" && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel configPanel" role="dialog" aria-modal="true" aria-labelledby="manual-link-title">
            <header className="modalHeader">
              <div>
                <h2 id="manual-link-title"><Plus size={18} /> 手动创建 WireGuard</h2>
                <p className="muted">{selectedNode.name} · 添加配置后，需预览差异并确认部署。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={closeCreateDialog}>
                <X size={18} />
              </button>
              <ConfigNavigation />
            </header>
            <form
              key={`create-config-modal-${selectedNode.id}`}
              onSubmit={(event) => void runAction(() => saveConfig(event, "create"), nodeActionKey(selectedNode.id, "create-config"))}
              className="gridForm describedForm"
            >
              <FormSection title="本端接口">
                <Field label="接口名称" hint="将在当前节点创建的 WireGuard 接口名，例如 wg0；最多 15 个字符。">
                  <input name="name" placeholder="wg0" required disabled={!selectedNodeOnline} />
                </Field>
                <Field label="本端隧道地址" hint="分配给当前 WireGuard 接口的虚拟 IP，例如 10.42.0.1/32 或 fd42::1/64；多个地址用逗号分隔。">
                  <input name="tunnel_ips" placeholder="10.42.0.1/24" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="监听端口" hint="当前节点接收 WireGuard 报文的本机 UDP 端口；仅主动连接对端时可以留空。">
                  <input name="listen_port" placeholder="51820" inputMode="numeric" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="MTU" hint="WireGuard 接口的最大报文大小；通常使用 1420，使用中间层或特殊网络时再降低。">
                  <input name="mtu" placeholder="1420" defaultValue="1420" inputMode="numeric" disabled={!selectedNodeOnline} />
                </Field>
                <RouteModeField disabled={!selectedNodeOnline} />
                <Field label="本端公钥" hint="当前接口的 WireGuard 公钥，44 位 base64；填写私钥时通常无需手动填写。">
                  <input name="public_key" placeholder="粘贴本端公钥" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="本端私钥" hint="当前接口使用的 WireGuard 私钥；主控保存后会下发到该节点。请勿填写其它接口的私钥。" wide>
                  <input type="password" autoComplete="new-password" name="private_key" placeholder="粘贴本端私钥" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="接口高级配置" hint="可选；追加到本端 [Interface] 区块，例如 PostUp、PostDown。内容错误可能导致接口启动失败。" wide>
                  <textarea name="interface_custom_config" placeholder="PostUp = ..." disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <FormSection title="对端配置" hint="可以稍后添加对端。填写任何对端参数时，请同时提供对端公钥。">
                <Field label="对端名称" hint="只用于在面板中识别这个对端，不会写入 WireGuard 配置。">
                  <input name="peer_name" placeholder="对端名称" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端公钥" hint="对端 WireGuard 接口的公钥。填写任意对端配置时，此项必须填写。">
                  <input name="peer_public_key" placeholder="粘贴对端公钥" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="经对端路由" hint="指定哪些目标地址通过这个对端发送（WireGuard AllowedIPs），例如 10.42.0.2/32；多个网段用逗号分隔。">
                  <input name="peer_allowed_ips" placeholder="172.20.0.0/14, fd00::/8" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端入口地址" hint="当前节点主动连接对端时使用的 IP 或域名；由对端主动连接本机时可以留空。">
                  <input name="peer_endpoint_host" placeholder="203.0.113.20" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端入口端口" hint="对端 WireGuard 实际监听的 UDP 端口；填写入口地址时必须同时填写。">
                  <input name="peer_endpoint_port" placeholder="51820" inputMode="numeric" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="保活间隔" hint="当前节点定期向对端发送保活包的秒数；穿越 NAT 时常用 25，直连环境可留空。">
                  <input name="peer_persistent_keepalive" placeholder="25" inputMode="numeric" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="预共享密钥" hint="双方 Peer 必须填写相同的 44 位密钥；可选，用于在 WireGuard 密钥之外增加一层共享密钥。">
                  <input type="password" autoComplete="new-password" name="peer_preshared_key" placeholder="粘贴预共享密钥" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端高级配置" hint="可选；追加到本端配置的 [Peer] 区块。内容错误可能导致接口启动失败。" wide>
                  <textarea name="peer_custom_config" placeholder="自定义对端配置行" disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <button type="submit" disabled={!selectedNodeOnline || actionPending(nodeActionKey(selectedNode.id, "create-config"))}><Plus size={16} /> {actionPending(nodeActionKey(selectedNode.id, "create-config")) ? "添加中" : "添加配置"}</button>
            </form>
          </section>
        </div>
      )}

      {createDialog === "external" && manualCreateProtocol === "gre" && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel configPanel" role="dialog" aria-modal="true" aria-labelledby="manual-gre-title">
            <header className="modalHeader">
              <div>
                <h2 id="manual-gre-title"><Network size={18} /> 手动创建 GRE</h2>
                <p className="muted">仅管理 {selectedNode.name} 上的 GRE 接口，对端配置需要自行维护。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={closeCreateDialog}>
                <X size={18} />
              </button>
              <ConfigNavigation />
            </header>
            <form
              key={`create-manual-gre-${selectedNode.id}`}
              onSubmit={(event) => void runAction(() => createManualGreConnection(event), nodeActionKey(selectedNode.id, "create-manual-gre"))}
              className="gridForm describedForm"
            >
              <FormSection title="接口" hint="Link42 只在当前节点创建接口；对端接口需要由其它系统或人工配置。">
                <Field label="本端接口名称" hint="最多 15 个字符，可使用字母、数字、下划线和连字符。" requiredMark>
                  <input name="interface_name" placeholder="gre_peer" required disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端接口名称" hint="可选，仅用于在连接详情中记录对端接口名，不会在对端创建接口。">
                  <input name="peer_interface_name" placeholder="gre_link42" disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <FormSection title="外层地址" hint="外层地址是 GRE 报文在真实网络中使用的源和目标地址。两端必须同为 IPv4 或同为 IPv6；IPv6 链路本地地址可填写 fe80::1%ens19。">
                <Field label="本端外层地址" hint="当前机器发送 GRE 报文时使用的源 IP，必须存在于本机网卡；使用云公网 EIP/NAT 时通常填写对应的内网 IP。链路本地 IPv6 请带上出口网卡，例如 fe80::1%ens19。" requiredMark>
                  <EndpointSelect
                    name="outer_local_ip"
                    defaultValue={managedGreLocalOuterIpDefault}
                    placeholder={managedGreLocalOuterIpDefault || "203.0.113.10"}
                    options={managedGreLocalOuterIpOptions}
                    disabled={!selectedNodeOnline}
                  />
                </Field>
                <Field label="对端外层地址" hint="当前机器发送 GRE 报文的目标 IP，应填写能够到达对端的地址，并与本端地址使用相同 IP 版本。" requiredMark>
                  <input name="outer_remote_ip" placeholder="198.51.100.20" required disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <FormSection title="隧道地址与路由" hint="隧道地址分配给 GRE 虚拟接口；路由决定哪些目标网段通过该接口发送。">
              <Field label="本端隧道地址" hint="分配给当前 GRE 接口的虚拟 IP，例如 10.42.8.1/30 或 fd42::1/64；可填写多条。" requiredMark>
                  <textarea name="tunnel_ips" rows={2} placeholder="10.42.9.1/30, fd42:9::1/64" required disabled={!selectedNodeOnline} />
                </Field>
                <Field label="对端隧道地址" hint="记录对端 GRE 接口的虚拟 IP，用于状态展示和推荐监测目标；不会在本机添加该地址。">
                  <textarea name="peer_tunnel_ips" rows={2} placeholder="10.42.9.2/30, fd42:9::2/64" disabled={!selectedNodeOnline} />
                </Field>
                <Field label="经隧道路由" hint="填写位于对端一侧、需要由当前节点通过 GRE 到达的网段；多个网段用逗号或换行分隔。" wide>
                  <textarea name="routes" rows={2} placeholder="10.90.0.0/24, fd90::/64" disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <FormSection title="高级" hint="不确定时保持默认。GRE Key 只用于匹配隧道，不提供加密。">
                <Field label="MTU" hint="GRE 接口最大报文大小；留空时 IPv4 默认 1476，IPv6 默认 1456。"><input name="mtu" placeholder="自动" inputMode="numeric" disabled={!selectedNodeOnline} /></Field>
                <Field label="GRE Key" hint="可选的数字标识，两端必须一致；它不提供加密或身份认证。"><input name="gre_key" inputMode="numeric" disabled={!selectedNodeOnline} /></Field>
                <Field label="TTL" hint="GRE 外层报文允许经过的最大路由跳数；留空使用系统默认值。"><input name="ttl" inputMode="numeric" disabled={!selectedNodeOnline} /></Field>
                <label className="checkField">
                  <input name="pmtudisc" type="checkbox" defaultChecked disabled={!selectedNodeOnline} />
                  <span>启用路径 MTU 探测（推荐）</span>
                </label>
                <label className="checkField">
                  <input name="encaplimit_enabled" type="checkbox" disabled={!selectedNodeOnline} />
                  <span>限制 IPv6 嵌套封装层数</span>
                </label>
                <Field label="IPv6 封装限制" hint="仅 GRE over IPv6 使用。关闭后不限制 IPv6 嵌套封装层数，可避免部分网络把报文变为下一头部 60。">
                  <input name="encaplimit" defaultValue="4" inputMode="numeric" disabled={!selectedNodeOnline} />
                </Field>
              </FormSection>
              <label className="checkField wideField dangerCheck">
                <input name="risk_accepted" type="checkbox" required disabled={!selectedNodeOnline} />
                <span>我已确认 GRE 不加密，底层网络允许 GRE（协议/下一头部 47）；普通 IPv4 NAT 通常不可用，IPv6 需要端到端可达。</span>
              </label>
              <button type="submit" disabled={!selectedNodeOnline || actionPending(nodeActionKey(selectedNode.id, "create-manual-gre"))}>
                <Plus size={16} /> {actionPending(nodeActionKey(selectedNode.id, "create-manual-gre")) ? "创建中" : "创建并启动本端 GRE"}
              </button>
            </form>
          </section>
        </div>
      )}

      {createDialog === "managed-protocol" && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel protocolSelectModal" role="dialog" aria-modal="true" aria-labelledby="managed-protocol-title">
            <header className="modalHeader">
              <div>
                <h2 id="managed-protocol-title"><GitBranch size={18} /> 选择连接协议</h2>
                <p className="muted">先选择连接类型，下一步再填写对应参数。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={closeCreateDialog}>
                <X size={18} />
              </button>
            </header>
            <div className="protocolChoice protocolChoiceModal" role="group" aria-label="连接协议">
              <button
                type="button"
                className="protocolCard"
                onClick={() => selectManagedCreateProtocol("wireguard")}
                disabled={!selectedNodeOnline || selectedPeerNodeOptions.length === 0}
              >
                <span className="protocolCardIcon"><ShieldCheck size={22} /></span>
                <span className="protocolCardBody">
                  <span className="protocolCardTitle">
                    <strong>WireGuard</strong>
                    <em>推荐</em>
                  </span>
                  <small>加密隧道，适合 NAT、移动公网和常规点对点互联。</small>
                  <span className="protocolCardMeta">支持中间层和自动密钥生成</span>
                </span>
              </button>
              <button
                type="button"
                className="protocolCard"
                onClick={() => selectManagedCreateProtocol("gre")}
                disabled={!nodeSupportsGre(selectedNode) || selectedGrePeerNodeOptions.length === 0}
              >
                <span className="protocolCardIcon"><Network size={22} /></span>
                <span className="protocolCardBody">
                  <span className="protocolCardTitle">
                    <strong>GRE</strong>
                    <em>IPv4 / IPv6</em>
                  </span>
                  <small>三层隧道，不加密，支持 IPv4 或 IPv6 外层，适合底层网络明确放行 GRE 的场景。</small>
                  <span className="protocolCardMeta">可从节点 IP 地址选择外层地址</span>
                </span>
              </button>
            </div>
            {selectedGrePeerNodeOptions.length === 0 && (
              <p className="protocolChoiceHint">GRE 需要当前节点和至少一个对端节点在线，并且双方 Agent 都支持 GRE。</p>
            )}
          </section>
        </div>
      )}

      {createDialog === "managed" && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel configPanel" role="dialog" aria-modal="true" aria-labelledby="managed-link-title">
            <header className="modalHeader">
              <div>
                <h2 id="managed-link-title"><GitBranch size={18} /> 创建{managedCreateProtocol === "gre" ? " GRE" : " WireGuard"} 受管连接</h2>
                <p className="muted">{selectedNode.name} · 创建后将自动部署、启动双方连接并设置开机自启。</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button"
                className="iconButton"
                onClick={closeCreateDialog}
              >
                <X size={18} />
              </button>
              <ConfigNavigation />
            </header>
            <form
              key={`create-managed-link-modal-${selectedNode.id}-${managedCreateProtocol}`}
              onSubmit={(event) => void runAction(
                () => managedCreateProtocol === "gre" ? createGreConnection(event) : createManagedLink(event),
                nodeActionKey(selectedNode.id, managedCreateProtocol === "gre" ? "create-gre-link" : "create-managed-link"),
              )}
              className="gridForm describedForm"
            >
              {managedCreateProtocol === "wireguard" ? (
                <>
              <FormSection title="节点与导入" hint="先选择连接的另一台节点。只有把现有配置转换为受管连接时，才需要选择导入配置。">
              <Field label="对端节点" hint="选择要与当前节点建立连接的另一台在线节点。">
                <select
                  name="peer_node_id"
                  required
                  disabled={!selectedNodeOnline}
                  onChange={(event) => {
                    selectManagedPeerNodeId(Number(event.currentTarget.value) || null);
                    setReplacePeerConfigId(null);
                  }}
                >
                  <option value="">选择节点</option>
                  {managedCreatePeerNodeOptions.map((item) => (
                    <option key={item.id} value={item.id}>{item.name}</option>
                  ))}
                </select>
              </Field>
              <Field label="替换本端导入配置" hint="仅在接管现有连接时选择。部署成功后，所选旧配置会由新的受管配置替代。">
                <select
                  value={replaceLocalConfigId || ""}
                  disabled={!selectedNodeOnline}
                  onChange={(event) => setReplaceLocalConfigId(Number(event.currentTarget.value) || null)}
                >
                  <option value="">不替换</option>
                  {configs.filter((item) => item.source === "imported" && !item.managed).map((item) => (
                    <option key={item.id} value={item.id}>{item.name}</option>
                  ))}
                </select>
              </Field>
              <Field
                label="替换对端导入配置"
                hint={replaceLocalConfigId ? "本端配置转为受管连接时，必须选择与它对应的对端导入配置。" : "仅在双方都已有导入配置并希望由 Link42 接管时选择。"}
              >
                <select
                  value={replacePeerConfigId || ""}
                  required={Boolean(replaceLocalConfigId)}
                  disabled={!selectedNodeOnline || !managedPeerNodeId}
                  onChange={(event) => setReplacePeerConfigId(Number(event.currentTarget.value) || null)}
                >
                  <option value="">不替换</option>
                  {replacePeerConfigOptions.map((item) => (
                    <option key={item.id} value={item.id}>{item.name}</option>
                  ))}
                </select>
              </Field>
              </FormSection>
              <FormSection title="接口与隧道地址" hint="这里填写双方虚拟接口的名称和地址，不是公网或物理网卡地址。">
              <Field label="本端接口名称" hint="将在当前节点创建的 WireGuard 接口名，例如 wg_gz_hk；最多 15 个字符。">
                <input name="local_interface_name" placeholder="wg-node-a" defaultValue={replaceLocalConfig?.name || ""} required disabled={!selectedNodeOnline} />
              </Field>
              <Field label="对端接口名称" hint="将在对端节点创建的 WireGuard 接口名；如果双方 Agent 在同一台机器上，两个名称必须不同。">
                <input name="peer_interface_name" placeholder="wg-node-b" defaultValue={replacePeerConfig?.name || ""} required disabled={!selectedNodeOnline} />
              </Field>
              <Field label="本端隧道地址" hint="分配给当前节点 WireGuard 接口的虚拟 IP，例如 10.42.0.1/32 或 fd42::1/64。">
                <input name="local_tunnel_ips" placeholder="10.42.0.1/32, fd42::1/64" defaultValue={replaceLocalConfig?.tunnel_ips.join(", ") || ""} required disabled={!selectedNodeOnline} />
              </Field>
              <Field label="对端隧道地址" hint="分配给对端节点 WireGuard 接口的虚拟 IP，例如 10.42.0.2/32 或 fd42::2/64。">
                <input name="peer_tunnel_ips" placeholder="10.42.0.2/32, fd42::2/64" defaultValue={replacePeerConfig?.tunnel_ips.join(", ") || ""} required disabled={!selectedNodeOnline} />
              </Field>
              <Field
                label="本端监听端口"
                hint={mimicActive
                  ? "mimic 透明匹配需要双方 WireGuard 都填写监听端口。"
                  : udp2rawActive
                    ? udp2rawServerSide === "peer"
                      ? "本端运行 udp2raw 客户端，通常不需要 WireGuard 监听端口，建议留空。"
                      : "本端运行 udp2raw 服务端时必须填写；UDP 模式下不能与服务端会话端口相同。"
                    : "可选；留空表示本端 WireGuard 不固定监听端口。"}
              >
                <input name="local_listen_port" placeholder="51820" defaultValue={replaceLocalConfig?.listen_port || ""} inputMode="numeric" required={mimicActive || (udp2rawActive && udp2rawServerSide === "local")} disabled={!selectedNodeOnline} />
              </Field>
              <Field
                label="对端监听端口"
                hint={mimicActive
                  ? "mimic 透明匹配需要双方 WireGuard 都填写监听端口。"
                  : udp2rawActive
                    ? udp2rawServerSide === "local"
                      ? "对端运行 udp2raw 客户端，通常不需要 WireGuard 监听端口，建议留空。"
                      : "对端运行 udp2raw 服务端时必须填写；UDP 模式下不能与服务端会话端口相同。"
                    : "可选；留空表示对端 WireGuard 不固定监听端口。"}
              >
                <input name="peer_listen_port" placeholder="51821" defaultValue={replacePeerConfig?.listen_port || ""} inputMode="numeric" required={mimicActive || (udp2rawActive && udp2rawServerSide === "peer")} disabled={!selectedNodeOnline} />
              </Field>
              </FormSection>
              <FormSection title="连接地址与路由" hint="入口地址是另一端主动连接时使用的真实网络地址。只需一端主动发起连接时，无法被访问的一侧可以留空。">
              <Field label="本端入口地址" hint="对端主动连接当前节点时使用，从当前节点的入口地址列表中选择；当前节点不能被主动访问时可留空。" requiredMark={mimicActive && selectedNodeOnline}>
                <EndpointSelect
                  key={`managed-local-endpoint-${replacePeerConfigId || "none"}-${managedLocalEndpointDefault}`}
                  name="local_endpoint_host"
                  defaultValue={managedLocalEndpointDefault}
                  placeholder={selectedLocalEndpoints[0] || "203.0.113.10"}
                  options={managedLocalEndpointOptions}
                  disabled={!selectedNodeOnline}
                  locked={udp2rawActive}
                />
              </Field>
              <Field label="本端入口端口" hint="对端连接当前节点时使用的目标 UDP 端口；留空使用本端监听端口。启用 udp2raw 后由中间层自动接管。">
                <input
                  name="local_endpoint_port"
                  placeholder="51820"
                  defaultValue={replaceLocalConfig?.listen_port || ""}
                  inputMode="numeric"
                  disabled={!selectedNodeOnline} readOnly={udp2rawActive}
                />
              </Field>
              <Field label="对端入口地址" hint="当前节点主动连接对端时使用，从对端节点的入口地址列表中选择；对端不能被主动访问时可留空。" requiredMark={mimicActive && selectedNodeOnline}>
                <EndpointSelect
                  key={`managed-peer-endpoint-${replaceLocalConfigId || "none"}-${managedPeerEndpointDefault}`}
                  name="peer_endpoint_host"
                  defaultValue={managedPeerEndpointDefault}
                  placeholder={selectedPeerEndpoints[0] || "203.0.113.20"}
                  options={managedPeerEndpointOptions}
                  disabled={!selectedNodeOnline}
                  locked={udp2rawActive}
                />
              </Field>
              <Field label="对端入口端口" hint="当前节点连接对端时使用的目标 UDP 端口；留空使用对端监听端口。启用 udp2raw 后由中间层自动接管。">
                <input
                  name="peer_endpoint_port"
                  placeholder="51821"
                  defaultValue={replacePeerConfig?.listen_port || ""}
                  inputMode="numeric"
                  disabled={!selectedNodeOnline} readOnly={udp2rawActive}
                />
              </Field>
              <Field label="本端经对端路由" hint="填写当前节点需要通过对端到达的地址或网段（WireGuard AllowedIPs）；留空只路由到对端隧道地址。">
                <input
                  key={`managed-local-allowed-${replaceLocalConfigId || "none"}-${replacePeerConfigId || "none"}-${managedLocalAllowedIpsDefault}`}
                  name="local_allowed_ips"
                  placeholder="10.42.0.2/32, 192.168.20.0/24"
                  defaultValue={managedLocalAllowedIpsDefault}
                  disabled={!selectedNodeOnline}
                />
              </Field>
              <Field label="对端经本端路由" hint="填写对端节点需要通过当前节点到达的地址或网段（WireGuard AllowedIPs）；留空只路由到本端隧道地址。">
                <input
                  key={`managed-peer-allowed-${replaceLocalConfigId || "none"}-${replacePeerConfigId || "none"}-${managedPeerAllowedIpsDefault}`}
                  name="peer_allowed_ips"
                  placeholder="10.42.0.1/32, 192.168.10.0/24"
                  defaultValue={managedPeerAllowedIpsDefault}
                  disabled={!selectedNodeOnline}
                />
              </Field>
              </FormSection>
              <MiddlewareFields value={middleware} change={setMiddleware} disabled={!selectedNodeOnline}
                localNode={selectedNode} peerNode={selectedManagedPeerNode} />
              <FormSection title="链路参数" hint="这些参数会同时应用到双方 WireGuard 接口。没有特殊网络要求时保持默认。">
              <ManagedMtuField middleware={middleware} disabled={!selectedNodeOnline}
                initial={replaceLocalConfig?.mtu || replacePeerConfig?.mtu || 1420} />
              <RouteModeField defaultValue={replaceLocalConfig?.table_name || replacePeerConfig?.table_name || "off"} disabled={!selectedNodeOnline} />
              </FormSection>
              <FormSection title="高级配置" hint="仅供需要 PostUp、PostDown 等自定义 wg-quick 配置的用户使用；内容会原样写入节点配置。">
              <Field label="本端接口高级配置" hint="追加到当前节点的 [Interface] 区块，例如 PostUp、PostDown。" wide>
                <textarea name="local_interface_custom_config" defaultValue={replaceLocalConfig?.interface_custom_config || ""} placeholder="PostUp = ..." disabled={!selectedNodeOnline} />
              </Field>
              <Field label="本端 Peer 高级配置" hint="追加到当前节点配置中的 [Peer] 区块。" wide>
                <textarea name="local_peer_custom_config" placeholder="允许路由之外的自定义对端配置行" disabled={!selectedNodeOnline} />
              </Field>
              <Field label="对端接口高级配置" hint="追加到对端节点的 [Interface] 区块，可与本端使用不同命令。" wide>
                <textarea name="peer_interface_custom_config" defaultValue={replacePeerConfig?.interface_custom_config || ""} placeholder="PostUp = ..." disabled={!selectedNodeOnline} />
              </Field>
              <Field label="对端 Peer 高级配置" hint="追加到对端节点配置中的 [Peer] 区块。" wide>
                <textarea name="peer_peer_custom_config" placeholder="允许路由之外的自定义对端配置行" disabled={!selectedNodeOnline} />
              </Field>
              </FormSection>
              {(replaceLocalConfigId || replacePeerConfigId) && (
                <label className="checkField wideField">
                  <input
                    type="checkbox"
                    checked={forceEndpointMismatch}
                    onChange={(event) => setForceEndpointMismatch(event.currentTarget.checked)}
                  />
                  <span>如果旧配置入口地址与所选节点地址不匹配，仍强制替换</span>
                </label>
              )}
              <button
                type="submit"
                disabled={
                  !selectedNodeOnline ||
                  managedCreatePeerNodeOptions.length === 0 ||
                  Boolean(replaceLocalConfigId && !replacePeerConfigId) ||
                  actionPending(nodeActionKey(selectedNode.id, "create-managed-link"))
                }
              >
                <GitBranch size={16} /> {actionPending(nodeActionKey(selectedNode.id, "create-managed-link")) ? "创建中" : "创建并启动双方连接"}
              </button>
                </>
              ) : (
                <>
              {!nodeSupportsGre(selectedNode) && (
                <div className="empty wideField">当前节点尚未上报 GRE 能力，请确认 Agent 已升级且系统支持 Linux iproute2 GRE 或 OpenWrt UCI GRE。</div>
              )}
              <FormSection title="基础" hint="Link42 会在双方节点创建并启动 GRE 三层接口；GRE 不加密，也不能像 UDP 一样直接穿越普通 NAT。">
                <Field label="对端节点" hint="选择要建立 GRE 的另一台节点；列表只显示在线且支持 GRE 的节点。" requiredMark>
                  <select
                    name="peer_node_id"
                    required
                    disabled={!nodeSupportsGre(selectedNode)}
                    onChange={(event) => selectManagedPeerNodeId(Number(event.currentTarget.value) || null)}
                  >
                    <option value="">选择节点</option>
                    {selectedGrePeerNodeOptions.map((item) => (
                      <option key={item.id} value={item.id}>{item.name}</option>
                    ))}
                  </select>
                </Field>
                <Field label="本端接口名称" hint="GRE 接口名最多 15 个字符，可使用字母、数字、下划线和连字符。" requiredMark>
                  <input name="local_interface_name" placeholder="gre_a_b" required disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="对端接口名称" hint="GRE 接口名最多 15 个字符，可使用字母、数字、下划线和连字符。" requiredMark>
                  <input name="peer_interface_name" placeholder="gre_b_a" required disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
              </FormSection>
              <FormSection title="外层地址" hint="对外地址表示另一端看到并连接的地址。标准直连只填下面两个地址；云公网 EIP/NAT 场景再展开高级映射。">
                <Field label="本端对外地址" hint="对端发送 GRE 报文时使用的目标地址，可从本端节点地址中选择；可以是公网 EIP。" requiredMark>
                  <EndpointSelect
                    key={`managed-gre-local-outer-${selectedNode.id}-${managedGreLocalOuterIpDefault}`}
                    name="local_outer_ip"
                    defaultValue={managedGreLocalOuterIpDefault}
                    placeholder={managedGreLocalOuterIpDefault || "203.0.113.10"}
                    options={managedGreLocalOuterIpOptions}
                    disabled={!nodeSupportsGre(selectedNode)}
                  />
                </Field>
                <Field label="对端对外地址" hint="本端发送 GRE 报文时使用的目标地址，可从对端节点地址中选择；必须与本端地址使用相同 IP 版本。" requiredMark>
                  <EndpointSelect
                    key={`managed-gre-peer-outer-${managedPeerNodeId || "none"}-${managedGrePeerOuterIpDefault}`}
                    name="peer_outer_ip"
                    defaultValue={managedGrePeerOuterIpDefault}
                    placeholder={managedGrePeerOuterIpDefault || "198.51.100.20"}
                    options={managedGrePeerOuterIpOptions}
                    disabled={!nodeSupportsGre(selectedNode) || !managedPeerNodeId}
                  />
                </Field>
                <details className="advancedDetails wideField">
                  <summary>云 NAT/EIP 高级映射</summary>
                  <div className="advancedGrid">
                    <Field label="本端实际绑定 IP" hint="本端机器网卡上真实存在的源 IP。公网 EIP 不在网卡上时填写对应内网 IP；留空使用本端对外地址。">
                      <EndpointSelect
                        key={`managed-gre-local-bind-${selectedNode.id}`}
                        name="local_bind_ip"
                        defaultValue=""
                        placeholder={managedGreLocalOuterIpDefault || "10.1.0.6"}
                        options={managedGreLocalOuterIpOptions}
                        disabled={!nodeSupportsGre(selectedNode)}
                      />
                    </Field>
                    <Field label="本端实际连接 IP" hint="本端发包时使用的实际目标 IP；通常与对端对外地址相同，留空即可。">
                      <EndpointSelect
                        key={`managed-gre-local-remote-${managedPeerNodeId || "none"}`}
                        name="local_remote_ip"
                        defaultValue=""
                        placeholder={managedGrePeerOuterIpDefault || "198.51.100.20"}
                        options={managedGrePeerOuterIpOptions}
                        disabled={!nodeSupportsGre(selectedNode) || !managedPeerNodeId}
                      />
                    </Field>
                    <Field label="对端实际绑定 IP" hint="对端机器网卡上真实存在的源 IP。公网 EIP 不在网卡上时填写对应内网 IP；留空使用对端对外地址。">
                      <EndpointSelect
                        key={`managed-gre-peer-bind-${managedPeerNodeId || "none"}`}
                        name="peer_bind_ip"
                        defaultValue=""
                        placeholder={managedGrePeerOuterIpDefault || "10.1.0.6"}
                        options={managedGrePeerOuterIpOptions}
                        disabled={!nodeSupportsGre(selectedNode) || !managedPeerNodeId}
                      />
                    </Field>
                    <Field label="对端实际连接 IP" hint="对端发包时使用的实际目标 IP；通常与本端对外地址相同，留空即可。">
                      <EndpointSelect
                        key={`managed-gre-peer-remote-${selectedNode.id}`}
                        name="peer_remote_ip"
                        defaultValue=""
                        placeholder={managedGreLocalOuterIpDefault || "203.0.113.10"}
                        options={managedGreLocalOuterIpOptions}
                        disabled={!nodeSupportsGre(selectedNode)}
                      />
                    </Field>
                  </div>
                </details>
              </FormSection>
              <FormSection title="隧道地址与路由" hint="隧道地址分配给 GRE 虚拟接口；路由决定每一端有哪些目标网段通过 GRE 发送。">
              <Field label="本端隧道地址" hint="分配给本端 GRE 接口的虚拟 IP，例如 10.42.8.1/30 或 fd42::1/64；可填写多条。" requiredMark>
                  <textarea name="local_tunnel_ips" rows={2} placeholder="10.42.8.1/30, fd42::1/64" required disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="对端隧道地址" hint="分配给对端 GRE 接口的虚拟 IP，例如 10.42.8.2/30 或 fd42::2/64；可填写多条。" requiredMark>
                  <textarea name="peer_tunnel_ips" rows={2} placeholder="10.42.8.2/30, fd42::2/64" required disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="本端经隧道路由" hint="填写位于对端一侧、需要由本端通过 GRE 到达的网段。">
                  <textarea name="local_routes" rows={2} placeholder="10.77.0.0/24, fd77::/64" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="对端经隧道路由" hint="填写位于本端一侧、需要由对端通过 GRE 到达的网段。">
                  <textarea name="peer_routes" rows={2} placeholder="10.88.0.0/24, fd88::/64" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
              </FormSection>
              <FormSection title="高级" hint="不确定时保持默认。GRE Key 只用于匹配隧道，不提供加密。">
                <Field label="MTU" hint="GRE 接口最大报文大小；IPv4 外层默认 1476，IPv6 外层默认 1456。">
                  <input name="mtu" placeholder="自动：IPv4 1476 / IPv6 1456" inputMode="numeric" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="GRE Key" hint="可选的数字标识，会同时配置到双方；不提供加密或身份认证。">
                  <input name="gre_key" placeholder="42" inputMode="numeric" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <Field label="TTL" hint="GRE 外层报文允许经过的最大路由跳数；留空使用系统默认值。">
                  <input name="ttl" placeholder="255" inputMode="numeric" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
                <label className="checkField">
                  <input name="pmtudisc" type="checkbox" defaultChecked disabled={!nodeSupportsGre(selectedNode)} />
                  <span>启用路径 MTU 探测（推荐）</span>
                </label>
                <label className="checkField">
                  <input name="encaplimit_enabled" type="checkbox" disabled={!nodeSupportsGre(selectedNode)} />
                  <span>限制 IPv6 嵌套封装层数</span>
                </label>
                <Field label="IPv6 封装限制" hint="仅 GRE over IPv6 使用。关闭后不限制 IPv6 嵌套封装层数，可避免部分网络无法处理下一头部 60。">
                  <input name="encaplimit" defaultValue="4" inputMode="numeric" disabled={!nodeSupportsGre(selectedNode)} />
                </Field>
              </FormSection>
              <label className="checkField wideField dangerCheck">
                <input name="risk_accepted" type="checkbox" required disabled={!nodeSupportsGre(selectedNode)} />
                <span>我已确认 GRE 不加密，双方底层网络允许 GRE（协议/下一头部 47）；普通 IPv4 NAT 通常不可用，IPv6 需要端到端可达。</span>
              </label>
              <button
                type="submit"
                disabled={!nodeSupportsGre(selectedNode) || selectedGrePeerNodeOptions.length === 0 || actionPending(nodeActionKey(selectedNode.id, "create-gre-link"))}
              >
                <GitBranch size={16} /> {actionPending(nodeActionKey(selectedNode.id, "create-gre-link")) ? "创建中" : "创建并启动 GRE"}
              </button>
                </>
              )}
            </form>
          </section>
        </div>
      )}

      <main className="networkShell" data-directory={networkView === "nodes" && !selectedNode ? "open" : "hidden"}>
        <NodeDirectory nodes={nodes} activeId={viewingNode ? selectedNode.id : null} ready={lastSync !== null || nodes.length > 0} syncIssue={syncIssue}
          onAdd={() => setNodeCreateOpen(true)} onEdit={editNode} onSelect={showNode} />
        <section className="workspaceContent" aria-label="网络工作区" tabIndex={-1}>
          <div className="workspaceInner">
            {syncIssue}
            {!lastSync && !viewingNode
              ? !syncFailed && <div className="dashboardCard loadingDashboard" role="status">正在加载网络概览…</div>
              : viewingNode ? (
                <NodeWorkspace key={selectedNode.id} node={selectedNode} system={nodeSystemLabel(selectedNode)}
                  connections={connections} loading={loadingConnections} readError={connectionsError} retry={refresh}
                  allowManaged={nodes.some((node) => node.id !== selectedNode.id && isNodeSelectable(node))}
                  pluginCount={availableNodePlugins.length} canOpenPlugins={nodePlugins.length > 0}
                  onPlugins={openNodePluginDialog} onBack={() => navigate("overview")} onEdit={() => editNode(selectedNode.id)}
                  onManual={openManualCreateDialog} onManaged={() => openManagedCreateDialog()}
                  candidates={importCandidates} expanded={importCandidatesExpanded}
                  toggleCandidates={() => setImportCandidatesExpanded((current) => !current)}
                  scanning={actionPending(nodeActionKey(selectedNode.id, "import-scan"))}
                  onScan={() => void runAction(requestImportScan, nodeActionKey(selectedNode.id, "import-scan"))}
                  importMessage={selectedNodeSupportsWgQuickImport ? "" : importScanUnavailableMessage(selectedNode, selectedNodeOnline)}
                  pending={(candidate) => actionPending(candidateActionKey(candidate.id))}
                  onImport={(candidate) => void runAction(() => importCandidate(candidate.id), candidateActionKey(candidate.id))}
                  onConfigure={(item, endpoint) => {
                    if (item.protocol_type === "wireguard") {
                      selectConnectionRef(null);
                      selectConfigId(endpoint?.id || item.id);
                    } else {
                      selectConfigId(null);
                      selectConnectionRef(item.connection_ref);
                    }
                    clearPlan();
                  }}
                  onMonitor={(item, endpoint) => setMonitor(monitorTarget(item.protocol_type, endpoint?.id ?? item.id,
                    selectedNode.id, selectedNode.name, endpoint?.interface_name || item.name, item))}
                />
              ) : (
                <NetworkOverview nodes={nodes} topology={topology} showMonitoring={networkView === "links"}
                  canvas={renderTopologyCanvas()} canResetLayout={canResetLayout}
                  onFullscreen={() => setTopologyFullscreenOpen(true)} onReset={() => setTopologyResetConfirmOpen(true)}
                  onMonitorView={() => navigate("links")} onAdd={() => setNodeCreateOpen(true)}
                  onNodes={() => {
                    if (window.matchMedia("(max-width: 850px)").matches) navigate("nodes");
                    requestAnimationFrame(() => document.querySelector<HTMLInputElement>(".nodeDirectory input")?.focus());
                  }}
                  configure={openConnection} monitor={openDirectionMonitor} />
              )}
          </div>
        </section>
      </main>

      {pendingConnection && selectedNodeId && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel compactModal" role="dialog" aria-modal="true" aria-labelledby="read-connection-title">
            <header className="modalHeader">
              <h2 id="read-connection-title"><GitBranch size={18} />读取连接配置</h2>
              <button type="button" data-close-dialog className="iconButton" aria-label="取消读取" onClick={() => {
                selectConfigId(null);
                selectConnectionRef(null);
              }}><X size={18} /></button>
            </header>
            {connectionReadError ? (
              <div role="alert" className="syncIssue">
                <span>{connectionReadError}</span>
                <button type="button" className="textButton" disabled={actionPending("connection:read")}
                  onClick={() => void runAction(() => selectedConfigId !== null
                    ? refreshConfigs(selectedNodeId) : refreshConnections(selectedNodeId), "connection:read")}>
                  <RefreshCw size={15} />重试
                </button>
              </div>
            ) : <p className="muted" role="status">正在读取 {selectedNode?.name} 的连接信息…</p>}
          </section>
        </div>
      )}

      {selectedGreConnection && selectedNode && selectedGreLocalEndpoint && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel configPanel" role="dialog" aria-modal="true" aria-labelledby="gre-config-title">
            <header className="modalHeader">
              <div>
                <h2 id="gre-config-title"><Network size={18} />GRE 连接配置</h2>
                <p className="muted">
                  {selectedGreNodeEndpoint?.node_name || selectedNode.name} / {selectedGreNodeEndpoint?.interface_name || selectedGreConnection.name}
                  {selectedGreNodePeerEndpoint ? ` → ${selectedGreNodePeerEndpoint.node_name || selectedGreNodePeerEndpoint.node_id}` : ""}
                  {" / "}{statusLabel(selectedGreConnection.status)}
                </p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button"
                className="iconButton"
                onClick={() => {
                  selectConnectionRef(null);
                  clearPlan();
                }}
              >
                <X size={18} />
              </button>
              <ConfigNavigation />
            </header>

            {!selectedGreAllNodesOnline && <div className="empty">{selectedGreIsManual ? "当前节点在线时才能修改、启动或删除 GRE 连接。" : "双方节点都在线时才能修改、启动或删除 GRE 连接。"}</div>}
            {selectedGreConnection.warnings.length > 0 && (
              <div className="empty">
                {selectedGreConnection.warnings.map((warning) => (
                  <div key={warning}>{warning}</div>
                ))}
              </div>
            )}
            {selectedGreConnection.endpoints.some((endpoint) => endpoint.last_error) && (
              <div className="empty dangerText">
                {selectedGreConnection.endpoints
                  .filter((endpoint) => endpoint.last_error)
                  .map((endpoint) => (
                    <div key={endpoint.endpoint_ref}>
                      {endpoint.node_name || endpoint.interface_name}：{endpoint.last_error}
                    </div>
                  ))}
              </div>
            )}

            <section className="modalSection">
              <p className="formNotice">{selectedGreIsManual
                ? "保存后将重新部署本端 GRE。对端由外部系统管理。"
                : "保存后将重新部署并启动双方 GRE。"}</p>
              {selectedGreIsManual ? (
                <form
                  key={`gre-manual-edit-${selectedGreConnection.connection_ref}`}
                  onSubmit={(event) => void runAction(() => saveGreConnection(event), connectionActionKey(selectedGreConnection.connection_ref, "save"))}
                  className="gridForm describedForm"
                >
                  <FormSection title="接口" hint="只修改当前节点上的 GRE 接口；对端接口名称仅作为记录，不会修改对端机器。">
                    <Field label="本端接口名称" hint="最多 15 个字符，可使用字母、数字、下划线和连字符。" requiredMark>
                      <input name="interface_name" defaultValue={selectedGreLocalEndpoint.interface_name} required disabled={!selectedGreAllNodesOnline} />
                    </Field>
                    <Field label="对端接口名称" hint="可选，仅用于在连接详情中记录对端接口名。">
                      <input name="peer_interface_name" defaultValue={editManualGrePeerInterfaceName} disabled={!selectedGreAllNodesOnline} />
                    </Field>
                  </FormSection>
                  <FormSection title="外层地址" hint="外层地址是 GRE 报文在真实网络中使用的源和目标地址，双方必须同为 IPv4 或同为 IPv6；IPv6 链路本地地址可填写 fe80::1%ens19。">
                    <Field label="本端外层地址" hint="当前机器发送 GRE 报文时使用的源 IP，必须存在于本机网卡；云公网 EIP/NAT 场景通常填写对应内网 IP。链路本地 IPv6 请带上出口网卡，例如 fe80::1%ens19。" requiredMark>
                      <EndpointSelect
                        key={`edit-manual-gre-local-${selectedGreConnection.connection_ref}-${editGreLocalOuterIpDefault}`}
                        name="outer_local_ip"
                        defaultValue={editGreLocalOuterIpDefault}
                        placeholder={editGreLocalOuterIpOptions[0]?.value || "203.0.113.10"}
                        options={editGreLocalOuterIpOptions}
                        disabled={!selectedGreAllNodesOnline}
                      />
                    </Field>
                    <Field label="对端外层地址" hint="当前机器发送 GRE 报文时使用的目标 IP，应填写能够到达对端的地址。" requiredMark>
                      <input name="outer_remote_ip" defaultValue={editGrePeerOuterIpDefault} required disabled={!selectedGreAllNodesOnline} />
                    </Field>
                  </FormSection>
                  <FormSection title="隧道地址与路由" hint="隧道地址分配给 GRE 虚拟接口；路由决定哪些目标网段通过该接口发送。">
              <Field label="本端隧道地址" hint="分配给当前 GRE 接口的虚拟 IP，可填写多个 IPv4/IPv6 CIDR。" requiredMark>
                      <textarea name="tunnel_ips" rows={2} defaultValue={selectedGreLocalEndpoint.tunnel_ips.join(", ")} required disabled={!selectedGreAllNodesOnline} />
                    </Field>
                    <Field label="对端隧道地址" hint="用于记录对端 GRE 接口地址、展示连接信息和推荐监测目标，不会在本机添加该地址。">
                      <textarea name="peer_tunnel_ips" rows={2} defaultValue={editManualGrePeerTunnelIps.join(", ")} disabled={!selectedGreAllNodesOnline} />
                    </Field>
                    <Field label="经隧道路由" hint="填写位于对端一侧、需要由当前节点通过 GRE 到达的网段。" wide>
                      <textarea name="routes" rows={2} defaultValue={selectedGreLocalEndpoint.routes.join(", ")} disabled={!selectedGreAllNodesOnline} />
                    </Field>
                  </FormSection>
                  <FormSection title="高级" hint="不确定时保持默认。GRE Key 只用于匹配隧道，不提供加密。">
                    <Field label="MTU" hint="GRE 接口最大报文大小；IPv4 外层通常 1476，IPv6 外层通常 1456。"><input name="mtu" defaultValue={selectedGreLocalEndpoint.mtu || 1476} inputMode="numeric" disabled={!selectedGreAllNodesOnline} /></Field>
                    <Field label="GRE Key" hint="可选的数字标识，必须与对端配置一致；不提供加密或身份认证。"><input name="gre_key" defaultValue={greProtocolString(selectedGreLocalEndpoint, "key")} inputMode="numeric" disabled={!selectedGreAllNodesOnline} /></Field>
                    <Field label="TTL" hint="GRE 外层报文允许经过的最大路由跳数；留空使用系统默认值。"><input name="ttl" defaultValue={greProtocolNumber(selectedGreLocalEndpoint, "ttl")} inputMode="numeric" disabled={!selectedGreAllNodesOnline} /></Field>
                    <label className="checkField">
                      <input name="pmtudisc" type="checkbox" defaultChecked={greProtocolBoolean(selectedGreLocalEndpoint, "pmtudisc", true)} disabled={!selectedGreAllNodesOnline} />
                      <span>启用路径 MTU 探测（推荐）</span>
                    </label>
                    <label className="checkField">
                      <input name="encaplimit_enabled" type="checkbox" defaultChecked={greProtocolNumber(selectedGreLocalEndpoint, "encaplimit") !== ""} disabled={!selectedGreAllNodesOnline} />
                      <span>限制 IPv6 嵌套封装层数</span>
                    </label>
                    <Field label="IPv6 封装限制" hint="仅 GRE over IPv6 使用。关闭后不限制嵌套封装层数，可避免部分网络无法处理下一头部 60。">
                      <input name="encaplimit" defaultValue={greProtocolNumber(selectedGreLocalEndpoint, "encaplimit") || "4"} inputMode="numeric" disabled={!selectedGreAllNodesOnline} />
                    </Field>
                  </FormSection>
                  <label className="checkField wideField dangerCheck">
                    <input name="risk_accepted" type="checkbox" required disabled={!selectedGreAllNodesOnline} />
                    <span>我已确认 GRE 不加密，底层网络允许 GRE（协议/下一头部 47）；普通 IPv4 NAT 通常不可用，IPv6 需要端到端可达。</span>
                  </label>
                  <button type="submit" disabled={!selectedGreAllNodesOnline || actionPending(connectionActionKey(selectedGreConnection.connection_ref, "save"))}>
                    <Check size={16} /> {actionPending(connectionActionKey(selectedGreConnection.connection_ref, "save")) ? "下发中" : "保存并下发本端配置"}
                  </button>
                </form>
              ) : selectedGrePeerEndpoint ? (
              <form
                key={`gre-edit-${selectedGreConnection.connection_ref}`}
                onSubmit={(event) => void runAction(() => saveGreConnection(event), connectionActionKey(selectedGreConnection.connection_ref, "save"))}
                className="gridForm describedForm"
              >
                <FormSection title="基础" hint="接口名称会分别写入对应节点；保存后 Link42 会重新部署并启动双方 GRE。">
                  <Field label="本端接口名称" hint={`节点：${selectedGreLocalEndpoint.node_name || selectedGreLocalEndpoint.node_id}；最多 15 个字符，可使用字母、数字、下划线和连字符。`} requiredMark>
                    <input name="local_interface_name" defaultValue={selectedGreLocalEndpoint.interface_name} required disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="对端接口名称" hint={`节点：${selectedGrePeerEndpoint.node_name || selectedGrePeerEndpoint.node_id}；最多 15 个字符，可使用字母、数字、下划线和连字符。`} requiredMark>
                    <input name="peer_interface_name" defaultValue={selectedGrePeerEndpoint.interface_name} required disabled={!selectedGreAllNodesOnline} />
                  </Field>
                </FormSection>
                <FormSection title="外层地址" hint="标准直连只需填写双方对外地址；公网 EIP 不在机器网卡上时，再展开高级映射填写实际绑定地址。">
                  <Field label="本端对外地址" hint="对端发送 GRE 报文时使用的目标地址，可以是本端公网 EIP。" requiredMark>
                    <EndpointSelect
                      key={`edit-gre-local-outer-${selectedGreConnection.connection_ref}-${editGreLocalOuterIpDefault}`}
                      name="local_outer_ip"
                      defaultValue={editGreLocalOuterIpDefault}
                      placeholder={editGreLocalOuterIpOptions[0]?.value || "203.0.113.10"}
                      options={editGreLocalOuterIpOptions}
                      disabled={!selectedGreAllNodesOnline}
                    />
                  </Field>
                  <Field label="对端对外地址" hint="本端发送 GRE 报文时使用的目标地址，必须与本端地址使用相同 IP 版本。" requiredMark>
                    <EndpointSelect
                      key={`edit-gre-peer-outer-${selectedGreConnection.connection_ref}-${editGrePeerOuterIpDefault}`}
                      name="peer_outer_ip"
                      defaultValue={editGrePeerOuterIpDefault}
                      placeholder={editGrePeerOuterIpOptions[0]?.value || "198.51.100.20"}
                      options={editGrePeerOuterIpOptions}
                      disabled={!selectedGreAllNodesOnline}
                    />
                  </Field>
                  <details className="advancedDetails wideField" open={Boolean(editGreLocalBindIpDefault || editGreLocalRemoteIpDefault || editGrePeerBindIpDefault || editGrePeerRemoteIpDefault)}>
                    <summary>云 NAT/EIP 高级映射</summary>
                    <div className="advancedGrid">
                      <Field label="本端实际绑定 IP" hint="本端机器网卡上真实存在的源 IP。公网 EIP 不在网卡上时填写对应内网 IP；留空使用本端对外地址。">
                        <EndpointSelect
                          key={`edit-gre-local-bind-${selectedGreConnection.connection_ref}-${editGreLocalBindIpDefault}`}
                          name="local_bind_ip"
                          defaultValue={editGreLocalBindIpDefault}
                          placeholder={editGreLocalOuterIpOptions[0]?.value || "10.1.0.6"}
                          options={editGreLocalOuterIpOptions}
                          disabled={!selectedGreAllNodesOnline}
                        />
                      </Field>
                      <Field label="本端实际连接 IP" hint="本端发包时使用的实际目标 IP；通常与对端对外地址相同，留空即可。">
                        <EndpointSelect
                          key={`edit-gre-local-remote-${selectedGreConnection.connection_ref}-${editGreLocalRemoteIpDefault}`}
                          name="local_remote_ip"
                          defaultValue={editGreLocalRemoteIpDefault}
                          placeholder={editGrePeerOuterIpOptions[0]?.value || "198.51.100.20"}
                          options={editGrePeerOuterIpOptions}
                          disabled={!selectedGreAllNodesOnline}
                        />
                      </Field>
                      <Field label="对端实际绑定 IP" hint="对端机器网卡上真实存在的源 IP。公网 EIP 不在网卡上时填写对应内网 IP；留空使用对端对外地址。">
                        <EndpointSelect
                          key={`edit-gre-peer-bind-${selectedGreConnection.connection_ref}-${editGrePeerBindIpDefault}`}
                          name="peer_bind_ip"
                          defaultValue={editGrePeerBindIpDefault}
                          placeholder={editGrePeerOuterIpOptions[0]?.value || "10.1.0.6"}
                          options={editGrePeerOuterIpOptions}
                          disabled={!selectedGreAllNodesOnline}
                        />
                      </Field>
                      <Field label="对端实际连接 IP" hint="对端发包时使用的实际目标 IP；通常与本端对外地址相同，留空即可。">
                        <EndpointSelect
                          key={`edit-gre-peer-remote-${selectedGreConnection.connection_ref}-${editGrePeerRemoteIpDefault}`}
                          name="peer_remote_ip"
                          defaultValue={editGrePeerRemoteIpDefault}
                          placeholder={editGreLocalOuterIpOptions[0]?.value || "203.0.113.10"}
                          options={editGreLocalOuterIpOptions}
                          disabled={!selectedGreAllNodesOnline}
                        />
                      </Field>
                    </div>
                  </details>
                </FormSection>
                <FormSection title="隧道地址与路由" hint="隧道地址分配给 GRE 虚拟接口；路由决定每一端有哪些目标网段通过 GRE 发送。">
              <Field label="本端隧道地址" hint="分配给本端 GRE 接口的虚拟 IP，可填写多个 IPv4/IPv6 CIDR。" requiredMark>
                    <textarea name="local_tunnel_ips" rows={2} defaultValue={selectedGreLocalEndpoint.tunnel_ips.join(", ")} required disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="对端隧道地址" hint="分配给对端 GRE 接口的虚拟 IP，可填写多个 IPv4/IPv6 CIDR。" requiredMark>
                    <textarea name="peer_tunnel_ips" rows={2} defaultValue={selectedGrePeerEndpoint.tunnel_ips.join(", ")} required disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="本端经隧道路由" hint="填写位于对端一侧、需要由本端通过 GRE 到达的网段。">
                    <textarea name="local_routes" rows={2} defaultValue={selectedGreLocalEndpoint.routes.join(", ")} disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="对端经隧道路由" hint="填写位于本端一侧、需要由对端通过 GRE 到达的网段。">
                    <textarea name="peer_routes" rows={2} defaultValue={selectedGrePeerEndpoint.routes.join(", ")} disabled={!selectedGreAllNodesOnline} />
                  </Field>
                </FormSection>
                <FormSection title="高级" hint="不确定时保持默认。这里的参数会同时下发到双方节点。">
                  <Field label="MTU" hint="GRE 接口最大报文大小；IPv4 外层通常 1476，IPv6 外层通常 1456。">
                    <input name="mtu" defaultValue={selectedGreLocalEndpoint.mtu || 1476} inputMode="numeric" disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="GRE Key" hint="可选的数字标识，会同时配置到双方；不提供加密或身份认证。">
                    <input name="gre_key" defaultValue={greProtocolString(selectedGreLocalEndpoint, "key")} inputMode="numeric" disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <Field label="TTL" hint="GRE 外层报文允许经过的最大路由跳数；留空使用系统默认值。">
                    <input name="ttl" defaultValue={greProtocolNumber(selectedGreLocalEndpoint, "ttl")} inputMode="numeric" disabled={!selectedGreAllNodesOnline} />
                  </Field>
                  <label className="checkField">
                    <input name="pmtudisc" type="checkbox" defaultChecked={greProtocolBoolean(selectedGreLocalEndpoint, "pmtudisc", true)} disabled={!selectedGreAllNodesOnline} />
                    <span>启用路径 MTU 探测（推荐）</span>
                  </label>
                  <label className="checkField">
                    <input name="encaplimit_enabled" type="checkbox" defaultChecked={greProtocolNumber(selectedGreLocalEndpoint, "encaplimit") !== ""} disabled={!selectedGreAllNodesOnline} />
                    <span>限制 IPv6 嵌套封装层数</span>
                  </label>
                  <Field label="IPv6 封装限制" hint="仅 GRE over IPv6 使用。关闭后双方不限制嵌套封装层数，可避免部分网络无法处理下一头部 60。">
                    <input name="encaplimit" defaultValue={greProtocolNumber(selectedGreLocalEndpoint, "encaplimit") || "4"} inputMode="numeric" disabled={!selectedGreAllNodesOnline} />
                  </Field>
                </FormSection>
                <label className="checkField wideField dangerCheck">
                  <input name="risk_accepted" type="checkbox" required disabled={!selectedGreAllNodesOnline} />
                  <span>我已确认 GRE 不加密，双方底层网络允许 GRE（协议/下一头部 47）；普通 IPv4 NAT 通常不可用，IPv6 需要端到端可达。</span>
                </label>
                <button
                  type="submit"
                  disabled={!selectedGreAllNodesOnline || actionPending(connectionActionKey(selectedGreConnection.connection_ref, "save"))}
                >
                  <Check size={16} /> {actionPending(connectionActionKey(selectedGreConnection.connection_ref, "save")) ? "下发中" : "保存并下发双方配置"}
                </button>
              </form>
              ) : null}
            </section>

            <section data-jump="连接操作" className="modalSection connectionActions">
              <h3>连接操作</h3>
              <div className="actionRow">
                <button type="button"
                  className="secondary"
                  disabled={!selectedGreAllNodesOnline || isGreBusy || isGreRunning || actionPending(connectionActionKey(selectedGreConnection.connection_ref, "start"))}
                  onClick={() => void runAction(startSelectedGreConnection, connectionActionKey(selectedGreConnection.connection_ref, "start"))}
                >
                  {actionPending(connectionActionKey(selectedGreConnection.connection_ref, "start")) || selectedGreConnection.status === "starting" ? "启动中" : selectedGreIsManual ? "启动本端连接" : "启动双方连接"}
                </button>
                <button type="button"
                  className="secondary"
                  disabled={!selectedGreAllNodesOnline || isGreBusy || isGreStopped || actionPending(connectionActionKey(selectedGreConnection.connection_ref, "stop"))}
                  onClick={() => void runAction(stopSelectedGreConnection, connectionActionKey(selectedGreConnection.connection_ref, "stop"))}
                >
                  {actionPending(connectionActionKey(selectedGreConnection.connection_ref, "stop")) || selectedGreConnection.status === "stopping" ? "断开中" : selectedGreIsManual ? "断开本端连接" : "断开双方连接"}
                </button>
                <button type="button"
                  className="danger"
                  disabled={!selectedGreAllNodesOnline || isGreBusy || !isGreStopped || actionPending(connectionActionKey(selectedGreConnection.connection_ref, "delete"))}
                  onClick={() => void runAction(deleteSelectedGreConnection, connectionActionKey(selectedGreConnection.connection_ref, "delete"))}
                >
                  {actionPending(connectionActionKey(selectedGreConnection.connection_ref, "delete")) ? "删除中" : "删除 GRE 连接"}
                </button>
              </div>
            </section>
          </section>
        </div>
      )}

      {selectedConfig && selectedNode && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel configPanel" role="dialog" aria-modal="true" aria-labelledby="peer-modal-title">
            <header className="modalHeader">
              <div>
                <h2 id="peer-modal-title"><GitBranch size={18} />WireGuard 连接配置</h2>
                <p className="muted">
                  {selectedNode.name} / {selectedConfig.name} · {statusLabel(selectedConfig.runtime_status)}
                  {peerStatus && ` ⇄ ${selectedManagedLinkPeerNode?.name || "对端"} · ${statusLabel(peerStatus)}`}
                </p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button"
                className="iconButton"
                onClick={() => {
                  selectConfigId(null);
                  clearPlan();
                }}
              >
                <X size={18} />
              </button>
              {!selectedConfigIsUnmanagedImport && detailsReady && <ConfigNavigation key={selectedConfig.id} />}
            </header>

            {!selectedNodeOnline && <div className="empty">Agent 已离线，当前节点暂不能修改或部署。</div>}

            {selectedNodeOnline && selectedConfigIsManagedLink && selectedManagedLinkPeerNode && !configNodesOnline && (
              <div className="empty">对端 Agent 已离线，暂不能执行双端操作。</div>
            )}
            {selectedConfigIsUnmanagedImport ? (
              <section className="modalSection">
                <h3>导入观察记录</h3>
                <div className="empty">该配置来自节点现有 wg-quick 文件，尚未归属 Link42 管理。接管或导入为受管连接前，系统不会修改、启停或删除节点上的原始配置文件。</div>
              </section>
            ) : !detailsReady || (selectedConfigIsManagedLink && !managedLink) ? (
              <section className="modalSection" role="status">
                {detailsError ? (
                  <>
                    <p className="formError">{detailsError}</p>
                    <button type="button" className="secondary" onClick={() => void refreshDetails()}>重新加载配置</button>
                  </>
                ) : "正在读取配置详情…"}
              </section>
            ) : selectedConfigIsManagedLink && managedLink ? (
              <section className="modalSection">
                <p className="formNotice">受管连接保存后将立即下发双方配置。</p>
                <form
                  key={`managed-edit-${selectedConfig.id}-${managedLink.peer_interface.id}`}
                  onSubmit={(event) => void runAction(() => saveManagedLink(event), configActionKey(selectedConfig.id, "save-managed-link"))}
                  className="gridForm describedForm"
                >
                  <FormSection title="接口与隧道地址" hint="这里填写双方虚拟接口的名称和地址，不是公网或物理网卡地址。">
                    <Field label="本端接口名称" hint={`当前节点 ${selectedNode.name} 上的 WireGuard 接口名，最多 15 个字符。`}>
                      <input name="local_interface_name" defaultValue={managedLink.local_interface.name} required disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="对端接口名称" hint={`对端节点 ${selectedManagedLinkPeerNode?.name || managedLink.peer_interface.node_id} 上的 WireGuard 接口名，最多 15 个字符。`}>
                      <input name="peer_interface_name" defaultValue={managedLink.peer_interface.name} required disabled={!selectedNodeOnline} />
                    </Field>
              <Field label="本端隧道地址" hint="分配给本端 WireGuard 接口的虚拟 IP；支持多个 IPv4/IPv6 CIDR。">
                      <input name="local_tunnel_ips" defaultValue={managedLink.local_interface.tunnel_ips.join(", ")} required disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="对端隧道地址" hint="分配给对端 WireGuard 接口的虚拟 IP；支持多个 IPv4/IPv6 CIDR。">
                      <input name="peer_tunnel_ips" defaultValue={managedLink.peer_interface.tunnel_ips.join(", ")} required disabled={!selectedNodeOnline} />
                    </Field>
                    <Field
                      label="本端监听端口"
                      hint={mimicActive
                        ? "mimic 透明匹配需要双方 WireGuard 都填写监听端口。"
                        : udp2rawActive
                          ? udp2rawServerSide === "peer"
                            ? "本端运行 udp2raw 客户端，通常不需要 WireGuard 监听端口，建议留空。"
                            : "本端运行 udp2raw 服务端时必须填写；UDP 模式下不能与服务端会话端口相同。"
                          : "可选；留空表示本端 WireGuard 不固定监听端口。"}
                    >
                      <input name="local_listen_port" defaultValue={managedLink.local_interface.listen_port || ""} inputMode="numeric" required={mimicActive || (udp2rawActive && udp2rawServerSide === "local")} disabled={!selectedNodeOnline} />
                    </Field>
                    <Field
                      label="对端监听端口"
                      hint={mimicActive
                        ? "mimic 透明匹配需要双方 WireGuard 都填写监听端口。"
                        : udp2rawActive
                          ? udp2rawServerSide === "local"
                            ? "对端运行 udp2raw 客户端，通常不需要 WireGuard 监听端口，建议留空。"
                            : "对端运行 udp2raw 服务端时必须填写；UDP 模式下不能与服务端会话端口相同。"
                          : "可选；留空表示对端 WireGuard 不固定监听端口。"}
                    >
                      <input name="peer_listen_port" defaultValue={managedLink.peer_interface.listen_port || ""} inputMode="numeric" required={mimicActive || (udp2rawActive && udp2rawServerSide === "peer")} disabled={!selectedNodeOnline} />
                    </Field>
                  </FormSection>
                  <FormSection title="连接地址与路由" hint="入口地址是另一端主动连接时使用的真实网络地址。只需一端主动发起连接时，无法被访问的一侧可以留空。">
                    <Field label="本端入口地址" hint="对端主动连接本节点时使用；本端不能被主动访问时可以留空。" requiredMark={mimicActive && selectedNodeOnline}>
                      <EndpointSelect
                        key={`edit-local-endpoint-${editLocalEndpointDefault}`}
                        name="local_endpoint_host"
                        defaultValue={editLocalEndpointDefault}
                        placeholder={selectedLocalEndpoints[0] || "203.0.113.10"}
                        options={editLocalEndpointOptions}
                        disabled={!selectedNodeOnline}
                        locked={udp2rawActive}
                      />
                    </Field>
                    <Field label="本端入口端口" hint="对端连接本节点时使用的目标 UDP 端口；留空使用本端监听端口。">
                      <input
                        name="local_endpoint_port"
                        defaultValue={(legacyDirectLink ? managedLink.peer_peer.endpoint_port : managedLink.local_endpoint_port) ?? ""}
                        inputMode="numeric"
                        disabled={!selectedNodeOnline} readOnly={udp2rawActive}
                      />
                    </Field>
                    <Field label="对端入口地址" hint="本端主动连接对端时使用；对端不能被主动访问时可以留空。" requiredMark={mimicActive && selectedNodeOnline}>
                      <EndpointSelect
                        key={`edit-peer-endpoint-${editPeerEndpointDefault}`}
                        name="peer_endpoint_host"
                        defaultValue={editPeerEndpointDefault}
                        placeholder={selectedManagedLinkPeerEndpoints[0] || "203.0.113.20"}
                        options={editPeerEndpointOptions}
                        disabled={!selectedNodeOnline}
                        locked={udp2rawActive}
                      />
                    </Field>
                    <Field label="对端入口端口" hint="本端连接对端时使用的目标 UDP 端口；留空使用对端监听端口。">
                      <input
                        name="peer_endpoint_port"
                        defaultValue={(legacyDirectLink ? managedLink.local_peer.endpoint_port : managedLink.peer_endpoint_port) ?? ""}
                        inputMode="numeric"
                        disabled={!selectedNodeOnline} readOnly={udp2rawActive}
                      />
                    </Field>
                    <Field label="本端经对端路由" hint="填写本端需要通过对端到达的地址或网段（WireGuard AllowedIPs）。">
                      <input name="local_allowed_ips" defaultValue={managedLink.local_peer.allowed_ips.join(", ")} required disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="对端经本端路由" hint="填写对端需要通过本端到达的地址或网段（WireGuard AllowedIPs）。">
                      <input name="peer_allowed_ips" defaultValue={managedLink.peer_peer.allowed_ips.join(", ")} required disabled={!selectedNodeOnline} />
                    </Field>
                  </FormSection>
                  <MiddlewareFields value={middleware} change={setMiddleware} disabled={!selectedNodeOnline}
                    localNode={selectedNode} peerNode={selectedManagedLinkPeerNode} defaults={managedLink.middleware} />
                  <FormSection title="链路参数" hint="这些参数会同时应用到双方 WireGuard 接口和 Peer。没有特殊网络要求时保持默认。">
                    <ManagedMtuField middleware={middleware} disabled={!selectedNodeOnline} editing
                      initial={managedLink.local_interface.mtu || managedLink.peer_interface.mtu || 1420} />
                    <RouteModeField defaultValue={managedLink.local_interface.table_name || ""} disabled={!selectedNodeOnline} />
                    <Field label="保活间隔" hint="双方定期发送保活包的秒数；穿越 NAT 时常用 25，直连环境可留空。">
                      <input name="persistent_keepalive" placeholder="25" defaultValue={managedLink.local_peer.persistent_keepalive ?? ""} inputMode="numeric" disabled={!selectedNodeOnline} />
                    </Field>
                  </FormSection>
                  <FormSection title="高级配置" hint="仅供需要 PostUp、PostDown 等自定义 wg-quick 配置的用户使用；内容会原样写入节点配置。">
                    <Field label="本端接口高级配置" hint="追加到本端 [Interface] 区块，例如 PostUp、PostDown。" wide>
                      <textarea name="local_interface_custom_config" defaultValue={managedLink.local_interface.interface_custom_config || ""} placeholder="PostUp = ..." disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="本端 Peer 高级配置" hint="追加到本端配置中的 [Peer] 区块。" wide>
                      <textarea name="local_peer_custom_config" defaultValue={managedLink.local_peer.peer_custom_config || ""} placeholder="允许路由之外的自定义对端配置行" disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="对端接口高级配置" hint="追加到对端 [Interface] 区块，可与本端使用不同命令。" wide>
                      <textarea name="peer_interface_custom_config" defaultValue={managedLink.peer_interface.interface_custom_config || ""} placeholder="PostUp = ..." disabled={!selectedNodeOnline} />
                    </Field>
                    <Field label="对端 Peer 高级配置" hint="追加到对端配置中的 [Peer] 区块。" wide>
                      <textarea name="peer_peer_custom_config" defaultValue={managedLink.peer_peer.peer_custom_config || ""} placeholder="允许路由之外的自定义对端配置行" disabled={!selectedNodeOnline} />
                    </Field>
                  </FormSection>
                  <button type="submit" disabled={!configNodesOnline || deploying || selectedConfigAnyTaskPending}>
                    <Check size={16} /> {actionPending(configActionKey(selectedConfig.id, "save-managed-link")) ? "下发中" : "保存并下发双方配置"}
                  </button>
                </form>
              </section>
            ) : (
              <ManualWireGuardEditor key={selectedConfig.id} config={selectedConfig} peer={peer}
                online={selectedNodeOnline} busy={deploying || selectedConfigAnyTaskPending}
                savingLocal={actionPending(configActionKey(selectedConfig.id, "save-config"))}
                savingPeer={actionPending(configActionKey(selectedConfig.id, "save-peer"))}
                onSaveLocal={(event) => void runAction(() => saveConfig(event, "update"), configActionKey(selectedConfig.id, "save-config"))}
                onSavePeer={(event) => void runAction(() => savePeer(event), configActionKey(selectedConfig.id, "save-peer"))}
                dirty={manualEdits.dirty} track={manualEdits.track} />
            )}

            <section data-jump={selectedConfigIsManagedLink ? "连接操作" : "部署与连接"} className="modalSection connectionActions">
              <h3>{selectedConfigIsManagedLink ? "连接操作" : "部署与连接"}</h3>
              {(manualEdits.dirty.local || manualEdits.dirty.peer) && (
                <p role="status" className="editWarning">
                  {[manualEdits.dirty.local && "本端接口", manualEdits.dirty.peer && "对端配置"].filter(Boolean).join("、")}有未保存的修改。部署计划只包含已保存的内容。
                </p>
              )}
              {!selectedConfigIsManagedLink && (
                <>
                  {selectedConfigIsUnmanagedImport && (
                    <>
                  <button type="button" className="secondary" disabled={!selectedNodeOnline || deploying || selectedConfigAnyTaskPending} onClick={() => void runAction(takeOverConfig, configActionKey(selectedConfigId, "take-over"))}>
                    <Upload size={16} /> {actionPending(configActionKey(selectedConfigId, "take-over")) ? "接管中" : "接管导入配置"}
                      </button>
                      <button type="button"
                        className="secondary"
                        disabled={!selectedNodeOnline}
                        onClick={() => {
                          selectConfigId(null);
                          clearPlan();
                          openManagedCreateDialog({ replaceLocalConfigId: selectedConfig.id });
                        }}
                      >
                        <GitBranch size={16} /> 导入为受管连接
                      </button>
                    </>
                  )}
                  {!selectedConfigIsUnmanagedImport && (
                    <button type="button" disabled={!selectedNodeOnline || deploying || selectedConfigAnyTaskPending} onClick={() => void runAction(createApplyPlan, configActionKey(selectedConfigId, "create-plan"))}>
                      <GitBranch size={16} /> {actionPending(configActionKey(selectedConfigId, "create-plan")) ? "生成中" : "生成部署计划"}
                    </button>
                  )}
                </>
              )}
              <div className="actionRow">
                {!selectedConfigIsManagedLink && !selectedConfigIsUnmanagedImport && (
                  <button type="button" className="secondary" disabled={!selectedNodeOnline || deploying || isConfigBusy || selectedConfigAnyTaskPending} onClick={() => void runAction(refreshDeployedConfig, configActionKey(selectedConfigId, "refresh-deployed"))}>
                    <RefreshCw size={16} /> {actionPending(configActionKey(selectedConfigId, "refresh-deployed")) ? "同步中" : "同步节点配置"}
                  </button>
                )}
                {!selectedConfigIsUnmanagedImport && (
                  <>
                    <button type="button" className="secondary" disabled={!configNodesOnline || isConfigBusy || isConfigRunning || selectedConfigAnyTaskPending} onClick={() => void runAction(startSelectedConfig, configActionKey(selectedConfigId, "start"))}>
                      {actionPending(configActionKey(selectedConfigId, "start")) || selectedConfig.runtime_status === "starting" ? "启动中" : selectedConfigIsManagedLink ? "启动双方连接" : "启动连接"}
                    </button>
                    <button type="button" className="secondary" disabled={!configNodesOnline || isConfigBusy || isConfigStopped || selectedConfigAnyTaskPending} onClick={() => void runAction(stopSelectedConfig, configActionKey(selectedConfigId, "stop"))}>
                      {actionPending(configActionKey(selectedConfigId, "stop")) || selectedConfig.runtime_status === "stopping" ? "断开中" : selectedConfigIsManagedLink ? "断开双方连接" : "断开连接"}
                    </button>
                  </>
                )}
                <button type="button" className="danger" disabled={selectedConfigIsUnmanagedImport ? selectedConfigAnyTaskPending : (!configNodesOnline || isConfigBusy || !isConfigStopped || selectedConfigAnyTaskPending)} onClick={() => void runAction(openDeleteDialog)}>
                  {selectedConfigIsManagedLink ? "删除双方配置" : selectedConfigIsUnmanagedImport ? "删除观察记录" : "删除配置"}
                </button>
              </div>
              {!selectedConfigIsManagedLink && plan && (
                <div className="plan">
                  <h3>{formatPlanTitle(plan.title)}</h3>
                  <p>{formatPlanSummary(plan.summary)}</p>
                  <p className="muted">
                    计划状态：{workflowStatusLabel(plan.status)}
                    {plan.task_status ? ` / 任务：${workflowStatusLabel(plan.task_status)}` : ""}
                  </p>
                  <PlanDiff diff={plan.diff} />
                  {plan.task_result && (plan.status === "failed" || plan.task_status === "failed") && (
                    <pre>{formatTaskResultForUser(plan.task_result, "部署任务执行失败")}</pre>
                  )}
                  <button type="button" disabled={!selectedNodeOnline || plan.status !== "draft" || !hasDeployDiff || selectedConfigAnyTaskPending} onClick={() => void runAction(confirmPlan, configActionKey(selectedConfigId, "confirm-plan"))}>
                    <Check size={16} /> {actionPending(configActionKey(selectedConfigId, "confirm-plan")) ? "执行中" : "确认执行"}
                  </button>
                </div>
              )}
            </section>
          </section>
        </div>
      )}

      {monitor && (
        <MonitorDialog key={monitor.key} target={monitor} refreshInterval={REFRESH_INTERVAL_MS}
          pending={actionPending(monitorActionKey(monitor.key, "save")) ? "save"
            : actionPending(monitorActionKey(monitor.key, "delete")) ? "delete" : null}
          run={(action, request) => void runAction(request, monitorActionKey(monitor.key, action))}
          changed={(message) => {
            notify("success", message);
            void Promise.all([refreshConfigs(monitor.nodeId), refreshConnections(monitor.nodeId), refreshTopology()])
              .catch((error) => notify("error", formatUserError(error)));
          }}
          close={() => setMonitor(null)} />
      )}

      {deleteDialogOpen && selectedConfig && (
        <div className="modalBackdrop" role="presentation">
          <section className="modalPanel compactModal" role="dialog" aria-modal="true" aria-labelledby="delete-config-title">
            <header className="modalHeader">
              <div>
                <h2 id="delete-config-title">删除配置</h2>
                <p className="muted">{selectedNode?.name || "节点"} / {selectedConfig.name}</p>
              </div>
              <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={() => setDeleteDialogOpen(false)}>
                <X size={18} />
              </button>
            </header>
            <div className="stack">
              <div className="empty">
                {selectedConfigIsManagedLink
                  ? "将从 Link42 中删除这条受管连接的双方记录。默认保留节点上的 WireGuard 配置和服务，之后仍可通过导入重新发现。"
                  : selectedConfigIsUnmanagedImport
                    ? "将只删除这条导入观察记录，不会修改节点上的原始配置文件或服务。"
                    : "将从 Link42 中删除这条 WireGuard 记录。默认保留节点上的配置文件和服务，之后仍可通过导入重新发现。"}
              </div>
              {!selectedConfigIsUnmanagedImport && (
                <label className="checkField dangerCheck">
                  <input
                    type="checkbox"
                    checked={deleteNodeConfig}
                    onChange={(event) => setDeleteNodeConfig(event.currentTarget.checked)}
                  />
                  <span>同时删除节点上的 WireGuard 配置文件和服务</span>
                </label>
              )}
              <div className="actionRow">
                <button type="button" className="secondary" onClick={() => setDeleteDialogOpen(false)}>取消</button>
                <button type="button"
                  className="danger"
                  disabled={actionPending(configActionKey(selectedConfig.id, "delete"))}
                  onClick={() => void runAction(deleteSelectedConfig, configActionKey(selectedConfig.id, "delete"))}
                >
                  {actionPending(configActionKey(selectedConfig.id, "delete"))
                    ? "删除中"
                    : deleteNodeConfig ? "删除记录并清理节点" : "仅删除 Link42 记录"}
                </button>
              </div>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
