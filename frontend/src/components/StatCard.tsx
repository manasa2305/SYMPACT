interface StatCardProps {
  label: string;
  value: number | string;
  trend?: "up" | "down" | "neutral";
  color?: "cyan" | "green" | "red" | "yellow" | "gray";
}

const colorMap = {
  cyan: "text-cyan-400 border-cyan-500/20 bg-cyan-500/5",
  green: "text-green-400 border-green-500/20 bg-green-500/5",
  red: "text-red-400 border-red-500/20 bg-red-500/5",
  yellow: "text-yellow-400 border-yellow-500/20 bg-yellow-500/5",
  gray: "text-gray-400 border-gray-500/20 bg-gray-500/5",
};

export default function StatCard({ label, value, color = "cyan" }: StatCardProps) {
  return (
    <div className={`rounded-lg border p-4 ${colorMap[color]}`}>
      <p className="text-xs uppercase tracking-wider text-gray-500 mb-1">{label}</p>
      <p className="text-2xl font-mono font-bold">{value}</p>
    </div>
  );
}
