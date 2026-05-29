import { Activity, FileText, History, Wrench, Settings } from "lucide-react";

interface SidebarProps {
  activeSection: string;
  onSectionChange: (section: string) => void;
}

export function Sidebar({ activeSection, onSectionChange }: SidebarProps) {
  const sections = [
    { id: "status", label: "Status", icon: Activity },
    { id: "logs", label: "Logs", icon: FileText },
    { id: "history", label: "History", icon: History },
    { id: "actions", label: "Actions", icon: Wrench },
    { id: "config", label: "Config", icon: Settings },
  ];

  return (
    <aside className="w-60 bg-[#252932] border-r border-[#1a1d23] flex flex-col">
      <nav className="flex-1 p-4 space-y-2">
        {sections.map((section) => {
          const Icon = section.icon;
          return (
            <button
              key={section.id}
              onClick={() => onSectionChange(section.id)}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg transition-all ${
                activeSection === section.id
                  ? "bg-[#2196f3]/20 text-[#2196f3]"
                  : "text-[#9aa0a6] hover:bg-[#1a1d23] hover:text-[#e8eaed]"
              }`}
            >
              <Icon className="w-5 h-5" />
              <span className="font-medium">{section.label}</span>
            </button>
          );
        })}
      </nav>
    </aside>
  );
}
