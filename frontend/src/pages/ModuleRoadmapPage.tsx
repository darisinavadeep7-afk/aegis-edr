import { Construction } from "lucide-react";
import { Badge, Card, CardContent, CardHeader } from "@/components/ui/primitives";

export function ModuleRoadmapPage({
  title,
  phase,
  description,
}: {
  title: string;
  phase: string;
  description: string;
}) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-slate-100">{title}</h1>
        <Badge tone="neutral">{phase}</Badge>
      </div>
      <Card>
        <CardHeader
          title="Module Scheduled in Incremental Roadmap"
          subtitle="Database models are provisioned; live telemetry/detection APIs arrive in this phase"
          action={<Construction className="h-4 w-4 text-amber-400" />}
        />
        <CardContent className="text-sm text-slate-300">
          <p>{description}</p>
          <p className="mt-3 text-xs text-slate-400">
            Per AegisEDR engineering standards, mock telemetry or simulated security detections are
            never presented as active capabilities.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
