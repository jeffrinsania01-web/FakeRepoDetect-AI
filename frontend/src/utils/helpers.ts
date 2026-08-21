import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function getRiskColor(level: string): string {
  switch (level) {
    case "low":
      return "text-green-500";
    case "medium":
      return "text-yellow-500";
    case "high":
      return "text-orange-500";
    case "critical":
      return "text-red-500";
    default:
      return "text-gray-500";
  }
}

export function getRiskBg(level: string): string {
  switch (level) {
    case "low":
      return "bg-green-500/10 border-green-500/30";
    case "medium":
      return "bg-yellow-500/10 border-yellow-500/30";
    case "high":
      return "bg-orange-500/10 border-orange-500/30";
    case "critical":
      return "bg-red-500/10 border-red-500/30";
    default:
      return "bg-gray-500/10 border-gray-500/30";
  }
}
