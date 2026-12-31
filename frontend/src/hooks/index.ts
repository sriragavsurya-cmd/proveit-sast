// ProveIt-SAST Frontend - Custom Hooks for API integration.
import { useState, useEffect, useCallback } from "react";
import { api } from "@/services/api";
import { Project, Alert, ScanRun, Verdict, Evidence, Report } from "@/types";

export function useProjects() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadProjects = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getProjects();
      setProjects(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load projects");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadProjects();
  }, [loadProjects]);

  const createProject = async (data: Partial<Project>) => {
    try {
      const project = await api.createProject(data);
      setProjects((prev) => [...prev, project]);
      return project;
    } catch (err: any) {
      setError(err?.message || "Failed to create project");
      throw err;
    }
  };

  return { projects, loading, error, createProject, refetch: loadProjects };
}

export function useAlerts(projectId?: string, state?: string, cwe?: string) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getAlerts(projectId, state, cwe);
      setAlerts(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load alerts");
    } finally {
      setLoading(false);
    }
  }, [projectId, state, cwe]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const updateAlert = async (id: string, data: Partial<Alert>) => {
    try {
      const updated = await api.updateAlert(id, data);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      return updated;
    } catch (err: any) {
      setError(err?.message || "Failed to update alert");
      throw err;
    }
  };

  return { alerts, loading, error, updateAlert, refetch: loadAlerts };
}

export function useScans(projectId?: string) {
  const [scans, setScans] = useState<ScanRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getScans(projectId);
      setScans(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load scans");
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  const createScan = async (data: Partial<ScanRun>) => {
    try {
      const scan = await api.createScan(data);
      setScans((prev) => [...prev, scan]);
      return scan;
    } catch (err: any) {
      setError(err?.message || "Failed to create scan");
      throw err;
    }
  };

  return { scans, loading, error, createScan, refetch: loadScans };
}

export function useAlertDetail(alertId: string) {
  const [alert, setAlert] = useState<Alert | null>(null);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [proof, setProof] = useState<any>(null);
  const [refutation, setRefutation] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlert = useCallback(async () => {
    try {
      setLoading(true);
      const [alertData, verdictData, proofData, refutationData] =
        await Promise.all([
          api.getAlert(alertId),
          api.getVerdict(alertId),
          api.getProof(alertId),
          api.getRefutation(alertId),
        ]);
      setAlert(alertData);
      setVerdict(verdictData);
      setProof(proofData);
      setRefutation(refutationData);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load alert detail");
    } finally {
      setLoading(false);
    }
  }, [alertId]);

  useEffect(() => {
    loadAlert();
  }, [loadAlert]);

  return {
    alert,
    verdict,
    proof,
    refutation,
    loading,
    error,
    refetch: loadAlert,
  };
}

export function useAnalytics(projectId?: string) {
  const [summary, setSummary] = useState<any>(null);
  const [verdicts, setVerdicts] = useState<any>(null);
  const [cwe, setCwe] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    try {
      setLoading(true);
      const [summaryData, verdictsData, cweData] = await Promise.all([
        api.getAnalytics(projectId),
        api.getVerdictDistribution(projectId),
        api.getCWEDistribution(projectId),
      ]);
      setSummary(summaryData);
      setVerdicts(verdictsData);
      setCwe(cweData);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load analytics");
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  return { summary, verdicts, cwe, loading, error, refetch: loadAnalytics };
}

export function useEvidence(alertId?: string) {
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvidence = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getEvidence(alertId);
      setEvidence(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load evidence");
    } finally {
      setLoading(false);
    }
  }, [alertId]);

  useEffect(() => {
    loadEvidence();
  }, [loadEvidence]);

  const createEvidence = async (data: Partial<Evidence>) => {
    try {
      const ev = await api.createEvidence(data);
      setEvidence((prev) => [...prev, ev]);
      return ev;
    } catch (err: any) {
      setError(err?.message || "Failed to create evidence");
      throw err;
    }
  };

  return { evidence, loading, error, createEvidence, refetch: loadEvidence };
}

export function useReports(projectId?: string, alertId?: string) {
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadReports = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getReports(projectId, alertId);
      setReports(data);
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load reports");
    } finally {
      setLoading(false);
    }
  }, [projectId, alertId]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const createReport = async (data: Partial<Report>) => {
    try {
      const report = await api.createReport(data);
      setReports((prev) => [...prev, report]);
      return report;
    } catch (err: any) {
      setError(err?.message || "Failed to create report");
      throw err;
    }
  };

  return { reports, loading, error, createReport, refetch: loadReports };
}
