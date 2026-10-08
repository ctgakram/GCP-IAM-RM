"use client";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { TrendPoint } from "@/types";

const SEVERITY_COLORS = { CRITICAL: "#b91c1c", HIGH: "#ea580c", MEDIUM: "#d97706", LOW: "#64748b" };

export function RiskTrendChart({ data }: { data: TrendPoint[] }) {
  const rows = data.map((d) => ({ ...d, date: d.date.slice(5) }));
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="h-56">
        <p className="mb-1 text-xs text-slate-500">New or reopened findings per day</p>
        <ResponsiveContainer>
          <AreaChart data={rows} margin={{ left: -20, right: 8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
            <XAxis dataKey="date" fontSize={11} />
            <YAxis allowDecimals={false} fontSize={11} />
            <Tooltip />
            {(["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const).map((s) => (
              <Area key={s} type="monotone" dataKey={s} stackId="1" stroke={SEVERITY_COLORS[s]} fill={SEVERITY_COLORS[s]} fillOpacity={0.6} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="h-56">
        <p className="mb-1 text-xs text-slate-500">Average score per day: context-aware vs baseline</p>
        <ResponsiveContainer>
          <LineChart data={rows} margin={{ left: -20, right: 8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
            <XAxis dataKey="date" fontSize={11} />
            <YAxis domain={[0, 100]} fontSize={11} />
            <Tooltip />
            <Legend wrapperStyle={{ fontSize: 11 }} />
            <Line type="monotone" dataKey="avg_context" name="context-aware" stroke="#0f172a" strokeWidth={2} connectNulls />
            <Line type="monotone" dataKey="avg_baseline" name="baseline" stroke="#94a3b8" strokeDasharray="4 3" connectNulls />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function ScoreComparisonChart({ data }: { data: { label: string; context: number; baseline: number }[] }) {
  return (
    <div className="h-72">
      <ResponsiveContainer>
        <BarChart data={data} margin={{ left: -20, right: 8, bottom: 40 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
          <XAxis dataKey="label" fontSize={10} angle={-35} textAnchor="end" interval={0} />
          <YAxis domain={[0, 100]} fontSize={11} />
          <Tooltip />
          <Legend verticalAlign="top" wrapperStyle={{ fontSize: 11 }} />
          <Bar dataKey="baseline" name="baseline (static)" fill="#cbd5e1" />
          <Bar dataKey="context" name="context-aware" fill="#0f172a" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
