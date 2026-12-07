'use client';

import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  LineChart,
  Line,
  CartesianGrid,
} from 'recharts';

const COLORS = ['#dbb498', '#c45c4a', '#e0a35a', '#6ea878', '#6a9bbf', '#9a8bbf'];

export function SeverityBarChart({
  data,
  onSelect,
}: {
  data: Array<{ name: string; value: number }>;
  onSelect?: (name: string) => void;
}) {
  if (!data.length) return <p className="muted">No chart data yet.</p>;
  return (
    <div className="chart-panel" data-testid="severity-bar-chart">
      <h3>Distribution</h3>
      <ResponsiveContainer width="100%" height={180}>
        <BarChart data={data}>
          <XAxis dataKey="name" tick={{ fill: '#8a8278', fontSize: 11 }} />
          <YAxis allowDecimals={false} tick={{ fill: '#8a8278', fontSize: 11 }} width={32} />
          <Tooltip
            contentStyle={{ background: '#1a1a1a', border: '1px solid #333', borderRadius: 6 }}
            labelStyle={{ color: '#f2ebe3' }}
          />
          <Bar
            dataKey="value"
            fill="#dbb498"
            radius={[4, 4, 0, 0]}
            cursor={onSelect ? 'pointer' : undefined}
            onClick={(d) => {
              const name = (d as { name?: string })?.name;
              if (name && onSelect) onSelect(name);
            }}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function DonutChart({
  data,
  title = 'Share',
}: {
  data: Array<{ name: string; value: number }>;
  title?: string;
}) {
  const total = data.reduce((s, d) => s + d.value, 0);
  if (!total) return <p className="muted">No chart data yet.</p>;
  return (
    <div className="chart-panel" data-testid="donut-chart">
      <h3>{title}</h3>
      <ResponsiveContainer width="100%" height={180}>
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={72} paddingAngle={2}>
            {data.map((_, i) => (
              <Cell key={i} fill={COLORS[i % COLORS.length]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{ background: '#1a1a1a', border: '1px solid #333', borderRadius: 6 }}
            labelStyle={{ color: '#f2ebe3' }}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TimelineChart({
  data,
  title = 'Timeline',
}: {
  data: Array<{ name: string; value: number }>;
  title?: string;
}) {
  if (!data.length) return <p className="muted">No timeline data yet.</p>;
  return (
    <div className="chart-panel" data-testid="timeline-chart">
      <h3>{title}</h3>
      <ResponsiveContainer width="100%" height={180}>
        <LineChart data={data}>
          <CartesianGrid stroke="#2a2a2a" strokeDasharray="3 3" />
          <XAxis dataKey="name" tick={{ fill: '#8a8278', fontSize: 10 }} />
          <YAxis allowDecimals={false} tick={{ fill: '#8a8278', fontSize: 11 }} width={28} />
          <Tooltip
            contentStyle={{ background: '#1a1a1a', border: '1px solid #333', borderRadius: 6 }}
            labelStyle={{ color: '#f2ebe3' }}
          />
          <Line type="monotone" dataKey="value" stroke="#dbb498" strokeWidth={2} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ProgressMeter({ label, present, total }: { label: string; present: number; total: number }) {
  const pct = total > 0 ? Math.round((present / total) * 100) : 0;
  return (
    <div style={{ marginBottom: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
        <span>{label}</span>
        <span className="muted">
          {present}/{total} ({pct}%)
        </span>
      </div>
      <div className="meter">
        <i style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
