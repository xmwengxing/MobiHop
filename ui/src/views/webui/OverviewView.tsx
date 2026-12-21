import { fetchStatus } from '../../api/client';
import { NetworkPanel, RelayCapacityCard } from '../../components';
import { useApi } from '../../hooks/useApi';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import type { UseWebSocketResult } from '../../hooks/useWebSocket';
import { MeshTopologyView } from '../MeshTopologyView';

export function OverviewView({ socket, list }: { socket: UseWebSocketResult; list: boolean }) {
  const backend = useBackendStatus();
  const statusQuery = useApi(fetchStatus);
  const status = backend.online && !statusQuery.error ? statusQuery.data : null;

  return <div className="space-y-4">
    <NetworkPanel surface="webui" />
    {/* 「中继与路径」占拓扑右侧栏（原「连接建议」+「本机信息」位置）；
        窄于断点时 overview-grid 单列，它自动排到拓扑下方竖排。 */}
    <MeshTopologyView socket={socket} list={list} status={status} aside={<RelayCapacityCard status={status} />} />
  </div>;
}
