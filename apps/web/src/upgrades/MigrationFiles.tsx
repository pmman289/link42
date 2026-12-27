import { CheckCircle2, Download } from "lucide-react";
import type { Candidate, Migration } from "./model";
import styles from "./UpgradeCenter.module.css";

function download(filename: string, content: string) {
  const file = new Blob([content], { type: "text/plain;charset=UTF-8" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 30_000);
}

function focusHeading(el: HTMLHeadingElement | null) {
  el?.focus({ preventScroll: true });
}

export function MigrationFiles({ data, nodes, back }: { data: Migration; nodes: Candidate[]; back: () => void }) {
  const command = `ansible-playbook -i inventory.ini ${data.filename}`;
  return <>
    <div className={styles.files}>
      <h3 tabIndex={-1} ref={focusHeading}>
        <CheckCircle2 size={19} />已生成 {nodes.length} 台节点的迁移文件
      </h3>
      <p>主控未下发升级任务。请在装有 Ansible 的管理机上操作，沿用现有 SSH 访问权限。</p>
      <div className={styles.downloads}>
        <button type="button" onClick={() => download(data.filename, data.content)}>
          <Download size={16} />下载迁移剧本
        </button>
        <button type="button" className="secondary" onClick={() => download("inventory.ini", data.inventory)}>
          <Download size={16} />下载清单模板
        </button>
      </div>
      <details className={styles.nodeKeys}>
        <summary>核对清单编号与节点名称 · {nodes.length} 台</summary>
        <dl>
          {nodes.map((node) => (
            <div key={node.node_id}>
              <dt><code>node_{node.node_id}</code></dt>
              <dd><strong>{node.name}</strong><small>{node.service} · v{node.current_version}</small></dd>
            </div>
          ))}
        </dl>
      </details>
      <ol>
        <li>将 <code>inventory.ini</code> 中的 <code>.invalid</code> 占位地址换成对应的 SSH 地址。自定义实例还需填写原配置目录、服务名和程序路径。</li>
        <li>先检查清单和已安装的版本，遇到不匹配时停止处理。
          <pre>{command} --check</pre>
        </li>
        <li>核对无误后逐台升级。完成后回到主控刷新预检，确认 Agent 已重新上线。
          <pre>{command}</pre>
        </li>
      </ol>
      <details>
        <summary>自定义实例与运行环境</summary>
        <p>在对应行配置 <code>link42_env_dir</code>、<code>link42_service_name</code> 和 <code>link42_agent_bin</code>。
          目标机需具备兼容 Ansible 的 Python 和 root 权限。直接以 root 登录时可设 <code>ansible_become=false</code>。
          不能运行 Ansible 的节点可在节点设置中获取本机升级命令。</p>
      </details>
    </div>
    <footer className={styles.footer}>
      <button type="button" className="secondary" onClick={back}>返回选择</button>
    </footer>
  </>;
}
