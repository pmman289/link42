import { ipVersion } from "./formRules";
import { formText, optionalInt, splitList } from "./formValues";

/** 只转换经过表单规则校验的值，保持单端和双端 GRE 选项的默认值一致。 */
function greOptions(form: FormData, localAddress: string) {
  return {
    peer_tunnel_ips: splitList(formText(form, "peer_tunnel_ips")),
    mtu: optionalInt(form.get("mtu"), "MTU") ?? (ipVersion(localAddress) === 6 ? 1456 : 1476),
    gre_key: formText(form, "gre_key") || null,
    ttl: optionalInt(form.get("ttl"), "TTL"),
    pmtudisc: form.get("pmtudisc") === "on",
    encaplimit: form.get("encaplimit_enabled") === "on" ? (optionalInt(form.get("encaplimit"), "IPv6 封装限制") ?? 4) : null,
    risk_accepted: form.get("risk_accepted") === "on",
  };
}

export function managedGrePayload(form: FormData) {
  const local = formText(form, "local_outer_ip");
  return {
    local_interface_name: formText(form, "local_interface_name"),
    peer_interface_name: formText(form, "peer_interface_name"),
    local_outer_ip: local,
    peer_outer_ip: formText(form, "peer_outer_ip"),
    local_bind_ip: formText(form, "local_bind_ip") || null,
    local_remote_ip: formText(form, "local_remote_ip") || null,
    peer_bind_ip: formText(form, "peer_bind_ip") || null,
    peer_remote_ip: formText(form, "peer_remote_ip") || null,
    local_tunnel_ips: splitList(formText(form, "local_tunnel_ips")),
    local_routes: splitList(formText(form, "local_routes")),
    peer_routes: splitList(formText(form, "peer_routes")),
    ...greOptions(form, local),
  };
}

export function manualGrePayload(form: FormData) {
  const local = formText(form, "outer_local_ip");
  return {
    protocol_type: "gre",
    interface_name: formText(form, "interface_name"),
    peer_interface_name: formText(form, "peer_interface_name") || null,
    outer_local_ip: local,
    outer_remote_ip: formText(form, "outer_remote_ip"),
    tunnel_ips: splitList(formText(form, "tunnel_ips")),
    routes: splitList(formText(form, "routes")),
    ...greOptions(form, local),
  };
}
