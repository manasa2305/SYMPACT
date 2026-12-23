interface BadgeProps {
  label: string;
  variant?: "success" | "danger" | "warning" | "info" | "neutral";
}

const variants = {
  success: "bg-green-500/10 text-green-400 border-green-500/20",
  danger: "bg-red-500/10 text-red-400 border-red-500/20",
  warning: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
  info: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
  neutral: "bg-gray-500/10 text-gray-400 border-gray-500/20",
};

export function riskBadgeVariant(status: string | null): BadgeProps["variant"] {
  if (!status) return "neutral";
  if (status === "HIGH_RISK") return "danger";
  if (status === "SUSPICIOUS") return "warning";
  return "success";
}

export function trustBadgeVariant(status: string): BadgeProps["variant"] {
  if (status === "trusted") return "success";
  if (status === "revoked" || status === "blocked") return "danger";
  if (status === "pending") return "warning";
  return "neutral";
}

export default function Badge({ label, variant = "neutral" }: BadgeProps) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${variants[variant]}`}>
      {label}
    </span>
  );
}
