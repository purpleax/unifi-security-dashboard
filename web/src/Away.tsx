import { dateTime } from './lib';
import { Card, Table } from './ui';

const span = (ms: number) => { const m = Math.max(1, Math.round(ms / 60_000)); return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}` : `${Math.round(m / 1440)} d`; };

export const TimeAway = ({ rows, since }: { rows: any[]; since: number }) => <Card wide title="Time away" note={since ? `When this device left your network and returned. Recorded since ${dateTime(since)}.` : undefined}>
  <Table empty="It hasn't been away." rows={rows.map((r) => ({ ...r, id: r.left_at }))} columns={[{ label: 'Left', cell: (r) => dateTime(r.left_at) }, { label: 'Returned', cell: (r) => r.returned ? dateTime(r.returned) : 'Not yet' }, { label: 'Away for', right: true, cell: (r) => span((r.returned ?? Date.now()) - r.left_at) }]} />
</Card>;
