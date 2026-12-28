import { fetchStatus } from '../../api/client';
import { NetworkPanel, NodeRestartingCard, RelayCapacityCard } from '../../components';
import { useApi } from '../../hooks/useApi';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import { useNodeRestarting } from '../../hooks/useNodeRestarting';
import type { UseWebSocketResult } from '../../hooks/useWebSocket';
import { MeshTopologyView } from '../MeshTopologyView';

export function OverviewView({ socket, list }: { socket: UseWebSocketResult; list: boolean }) {
  const backend = useBackendStatus();
  const restarting = useNodeRestarting();
  const statusQuery = useApi(fetchStatus);
  // 节点重启期间统一展示加载态，不渲染会各自报错的卡片（拓扑 / 网络 / 中继）。
  if (restarting) return <div className="space-y-4"><NodeRestartingCard /></div>;
  const status = backend.online && !statusQuery.error ? statusQuery.data : null;

  return <div className="space-y-4">
    <NetworkPanel surface="webui" />
    {/* 「中继与路径」占拓扑右侧栏（原「连接建议」+「本机信息」位置）；
        窄于断点时 overview-grid 单列，它自动排到拓扑下方竖排。 */}
    <MeshTopologyView socket={socket} list={list} status={status} aside={<RelayCapacityCard status={status} />} />
  </div>;
}