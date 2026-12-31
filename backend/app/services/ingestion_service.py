"""ProveIt-SAST Ingestion Service - SARIF parsing and normalization."""

import hashlib
import json
import os
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import structlog

logger = structlog.get_logger("ingestion")


class SARIFParser:
    """Parse SARIF output from Semgrep and CodeQL."""

    @staticmethod
    def parse_sarif(
        sarif_data: dict[str, Any], scan_run_id: str
    ) -> list[dict[str, Any]]:
        """Parse a SARIF object into normalized alerts."""
        alerts = []
        runs = sarif_data.get("runs", [])

        for run in runs:
            tool = run.get("tool", {})
            engine = tool.get("driver", {}).get("name", "unknown").lower()
            results = run.get("results", [])

            for result in results:
                alert = SARIFParser._normalize_result(result, engine, scan_run_id)
                if alert:
                    alerts.append(alert)

        return alerts

    @staticmethod
    def parse_sarif_file(file_path: str, scan_run_id: str) -> list[dict[str, Any]]:
        """Parse a SARIF file from disk."""
        with open(file_path, "r", encoding="utf-8") as f:
            sarif_data = json.load(f)
        return SARIFParser.parse_sarif(sarif_data, scan_run_id)

    @staticmethod
    def _normalize_result(
        result: dict[str, Any], engine: str, scan_run_id: str
    ) -> dict[str, Any] | None:
        """Normalize a single SARIF result."""
        rule_id = result.get("ruleId", "unknown")
        message = result.get("message", {}).get("text", "")

        # Extract CWE from rule tags or properties
        cwe = SARIFParser._extract_cwe(result)

        # Extract location
        locations = result.get("locations", [])
        file_path = "unknown"
        line_start = 0
        line_end = 0

        if locations:
            physical_location = locations[0].get("physicalLocation", {})
            file_path = physical_location.get("artifactLocation", {}).get(
                "uri", "unknown"
            )
            region = physical_location.get("region", {})
            line_start = region.get("startLine", 0)
            line_end = region.get("endLine", line_start)

        # Extract severity
        raw_severity = SARIFParser._normalize_severity(result)

        # Extract data flow
        data_flow_steps = SARIFParser._extract_data_flow(result)

        # Create dedup group ID
        dedup_key = f"{cwe}:{file_path}:{line_start}:{rule_id}"
        dedup_group_id = hashlib.sha256(dedup_key.encode()).hexdigest()[:16]

        return {
            "scan_run_id": scan_run_id,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": file_path,
            "line_start": line_start,
            "line_end": line_end,
            "raw_severity": raw_severity,
            "message": message,
            "data_flow_steps": data_flow_steps,
            "dedup_group_id": dedup_group_id,
            "engine": engine,
        }

    @staticmethod
    def _extract_cwe(result: dict[str, Any]) -> str | None:
        """Extract CWE identifier from a SARIF result."""
        properties = result.get("properties", {})
        tags = properties.get("tags", [])
        for tag in tags:
            if tag.startswith("cwe:"):
                return tag.replace("cwe:", "CWE-")
            if tag.startswith("CWE-"):
                return tag

        rule = result.get("rule", {})
        rule_properties = rule.get("properties", {})
        tags = rule_properties.get("tags", [])
        for tag in tags:
            if tag.startswith("cwe:"):
                return tag.replace("cwe:", "CWE-")
            if tag.startswith("CWE-"):
                return tag

        return None

    @staticmethod
    def _normalize_severity(result: dict[str, Any]) -> str:
        """Normalize severity from SARIF result."""
        level = result.get("level", "warning").lower()
        severity_map = {
            "error": "high",
            "warning": "medium",
            "note": "low",
            "none": "info",
        }
        return severity_map.get(level, "medium")

    @staticmethod
    def _extract_data_flow(result: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract data flow steps from SARIF result."""
        flows = result.get("flows", [])
        steps = []
        for flow in flows:
            step = {
                "source": flow.get("source", ""),
                "sanitizers": flow.get("sanitizers", []),
                "sink": flow.get("sink", ""),
            }
            steps.append(step)
        return steps


class DeduplicationEngine:
    """Deduplicate near-identical alerts."""

    @staticmethod
    def deduplicate(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group near-duplicate alerts and merge them."""
        groups = {}

        for alert in alerts:
            group_id = alert.get("dedup_group_id")
            if group_id not in groups:
                groups[group_id] = []
            groups[group_id].append(alert)

        merged = []
        for group_id, group_alerts in groups.items():
            if len(group_alerts) == 1:
                merged.append(group_alerts[0])
            else:
                merged.append(DeduplicationEngine._merge_group(group_alerts))

        return merged

    @staticmethod
    def _merge_group(alerts: list[dict[str, Any]]) -> dict[str, Any]:
        """Merge a group of duplicate alerts into one."""
        primary = alerts[0]
        merged = dict(primary)
        merged["merged_from"] = [a.get("rule_id") for a in alerts]
        merged["merge_count"] = len(alerts)
        merged["merged_at"] = datetime.now(UTC).isoformat()
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        for alert in alerts[1:]:
            if severity_order.get(
                alert.get("raw_severity", "info"), 0
            ) > severity_order.get(merged.get("raw_severity", "info"), 0):
                merged["raw_severity"] = alert.get("raw_severity")
        return merged


class SemgrepIntegration:
    """Semgrep scanner integration with SARIF output."""

    def __init__(self, rules: str = "auto", timeout: int = 300):
        self.rules = rules
        self.timeout = timeout

    async def scan(self, project_path: str, commit_sha: str) -> dict[str, Any]:
        """Run Semgrep scan on a project path and return SARIF results."""
        import subprocess

        try:
            cmd = [
                "semgrep",
                "--config",
                self.rules,
                "--json",
                "--timeout",
                str(self.timeout),
                project_path,
            ]
            result = subprocess.run(  # noqa: ASYNC221 — subprocess needed for external scan tool
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 60,
                check=False,
            )
            if result.returncode == 0:
                try:
                    semgrep_data = json.loads(result.stdout)
                except json.JSONDecodeError:
                    semgrep_data = {"results": []}
                # Convert Semgrep native JSON to SARIF-compatible format
                sarif_data = self._semgrep_to_sarif(semgrep_data.get("results", []))
                return {
                    "success": True,
                    "sarif": sarif_data,
                    "engine": "semgrep",
                    "commit_sha": commit_sha,
                    "raw_output": result.stdout[:5000] if result.stdout else "",
                }
            else:
                return {
                    "success": False,
                    "error": result.stderr
                    or f"Semgrep exited with code {result.returncode}",
                    "engine": "semgrep",
                    "commit_sha": commit_sha,
                }
        except FileNotFoundError:
            return {
                "success": False,
                "error": "Semgrep CLI not installed. Install with: pip install semgrep",
                "engine": "semgrep",
                "commit_sha": commit_sha,
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"Semgrep scan timed out after {self.timeout} seconds",
                "engine": "semgrep",
                "commit_sha": commit_sha,
            }
        except Exception as e:  # noqa: BLE001 — semgrep scan failures return error dict
            return {
                "success": False,
                "error": str(e),
                "engine": "semgrep",
                "commit_sha": commit_sha,
            }

    @staticmethod
    def _semgrep_to_sarif(semgrep_results: list[dict[str, Any]]) -> dict[str, Any]:
        """Convert Semgrep native JSON output to SARIF-compatible format.

        Semgrep JSON fields:
          - check_id → ruleId
          - path → locations[0].physicalLocation.artifactLocation.uri
          - start.line / end.line → locations[0].physicalLocation.region.startLine/endLine
          - extra.message → message.text
          - extra.metadata.cwe → properties.tags (as cwe:XXX)
          - extra.metadata.severity → level
        """
        sarif_results = []
        for result in semgrep_results:
            extra = result.get("extra", {})
            metadata = extra.get("metadata", {})

            # Extract CWE tags from metadata
            cwe_tags = []
            cwe_list = metadata.get("cwe", [])
            for cwe in cwe_list:
                if isinstance(cwe, str):
                    if cwe.startswith("CWE-"):
                        # Extract just "CWE-89" from "CWE-89: description text"
                        cwe_code = cwe.split(":")[0].split(" ")[0]
                        cwe_tags.append(cwe_code)
                    elif ":" in cwe:
                        parts = cwe.split(":", 1)
                        if parts[0] == "CWE":
                            cwe_code = parts[1].strip().split(" ")[0]
                            cwe_tags.append(f"CWE-{cwe_code}")

            # Build location
            locations = []
            start = result.get("start", {})
            end = result.get("end", {})
            path = result.get("path", "")
            if path:
                locations.append(
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": path},
                            "region": {
                                "startLine": start.get("line", 0),
                                "endLine": end.get("line", start.get("line", 0)),
                            },
                        },
                    }
                )

            sarif_results.append(
                {
                    "ruleId": result.get("check_id", "unknown"),
                    "message": {"text": extra.get("message", "")},
                    "level": SemgrepIntegration._map_severity(
                        extra.get("severity", "warning")
                    ),
                    "locations": locations,
                    "properties": {
                        "tags": cwe_tags,
                    },
                }
            )

        return {
            "runs": [
                {"tool": {"driver": {"name": "semgrep"}}, "results": sarif_results}
            ]
        }

    @staticmethod
    def _map_severity(severity: str) -> str:
        """Map Semgrep severity to SARIF level."""
        severity_map = {
            "ERROR": "error",
            "WARNING": "warning",
            "INFO": "note",
            "error": "error",
            "warning": "warning",
            "info": "note",
        }
        return severity_map.get(str(severity), "warning")


class CodeQLIntegration:
    """CodeQL scanner integration with SARIF output."""

    def __init__(self, cli_path: str = "codeql", timeout: int = 600):
        self.cli_path = cli_path
        self.timeout = timeout

    async def scan(
        self, project_path: str, commit_sha: str, language: str = "python"
    ) -> dict[str, Any]:
        """Run CodeQL scan on a project path and return SARIF results."""
        import os
        import subprocess
        import tempfile

        try:
            db_path = os.path.join(tempfile.gettempdir(), f"codeql-db-{commit_sha[:8]}")
            create_cmd = [
                self.cli_path,
                "database",
                "create",
                db_path,
                f"--language={language}",
                project_path,
            ]
            result = subprocess.run(  # noqa: ASYNC221 — subprocess needed for external scan tool
                create_cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if result.returncode != 0:
                return {
                    "success": False,
                    "error": result.stderr or "CodeQL database creation failed",
                    "engine": "codeql",
                    "commit_sha": commit_sha,
                }

            sarif_path = os.path.join(
                tempfile.gettempdir(), f"codeql-results-{commit_sha[:8]}.sarif"
            )
            query_cmd = [
                self.cli_path,
                "query",
                "run",
                "--database",
                db_path,
                "--format=sarif-latest",
                f"--output={sarif_path}",
            ]
            result = subprocess.run(  # noqa: ASYNC221 — subprocess needed for external scan tool
                query_cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if result.returncode == 0:
                try:
                    with open(sarif_path, "r") as f:  # noqa: ASYNC230
                        sarif_data = json.load(f)
                except (json.JSONDecodeError, FileNotFoundError):
                    sarif_data = {"runs": []}
                return {
                    "success": True,
                    "sarif": sarif_data,
                    "engine": "codeql",
                    "commit_sha": commit_sha,
                    "sarif_path": sarif_path,
                }
            else:
                return {
                    "success": False,
                    "error": result.stderr or "CodeQL query execution failed",
                    "engine": "codeql",
                    "commit_sha": commit_sha,
                }
        except FileNotFoundError:
            return {
                "success": False,
                "error": "CodeQL CLI not installed. Download from: https://github.com/github/codeql-cli",
                "engine": "codeql",
                "commit_sha": commit_sha,
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"CodeQL scan timed out after {self.timeout} seconds",
                "engine": "codeql",
                "commit_sha": commit_sha,
            }
        except Exception as e:  # noqa: BLE001 — codeql scan failures return error dict
            return {
                "success": False,
                "error": str(e),
                "engine": "codeql",
                "commit_sha": commit_sha,
            }


class IngestionPipeline:
    """Complete ingestion pipeline: scan -> parse -> normalize -> deduplicate -> persist."""

    def __init__(self, db_connection=None):
        self.db = db_connection
        self.semgrep = SemgrepIntegration()
        self.codeql = CodeQLIntegration()
        self.parser = SARIFParser()
        self.dedup = DeduplicationEngine()

    async def run_ingestion(
        self,
        project_id: str,
        commit_sha: str,
        engines: list[str] | None = None,
        project_path: str | None = None,
        sarif_file: str | None = None,
    ) -> dict[str, Any]:
        """Run the complete ingestion pipeline."""
        engines = engines or ["semgrep"]
        all_alerts = []
        scan_runs = []

        for engine in engines:
            if sarif_file and os.path.exists(sarif_file):
                with open(sarif_file, encoding="utf-8") as f:  # noqa: ASYNC230 — one-time file read during ingestion
                    sarif_data = json.load(f)
                sarif_result = {
                    "success": True,
                    "sarif": sarif_data,
                    "engine": engine,
                }
            elif engine == "semgrep":
                sarif_result = await self.semgrep.scan(project_path or ".", commit_sha)
            elif engine == "codeql":
                sarif_result = await self.codeql.scan(
                    project_path or ".", commit_sha, language="python"
                )
            else:
                sarif_result = {
                    "success": False,
                    "error": f"Unknown engine: {engine}",
                    "engine": engine,
                }

            if not sarif_result.get("success"):
                logger.warning(
                    "scan_failed", engine=engine, error=sarif_result.get("error")
                )
                continue

            scan_run_id = str(uuid4())
            alerts = self.parser.parse_sarif(sarif_result["sarif"], scan_run_id)
            logger.info(
                "sarif_parsed",
                engine=engine,
                alert_count=len(alerts),
                scan_run_id=scan_run_id,
            )

            alerts = self.dedup.deduplicate(alerts)
            logger.info("deduplicated", engine=engine, alert_count=len(alerts))

            all_alerts.extend(alerts)
            scan_runs.append(
                {
                    "id": scan_run_id,
                    "project_id": project_id,
                    "commit_sha": commit_sha,
                    "engine": engine,
                    "status": "completed",
                    "alert_count": len(alerts),
                }
            )

        if self.db:
            await self._persist_scan_results(
                project_id, commit_sha, scan_runs, all_alerts
            )

        return {
            "scan_runs": scan_runs,
            "alerts": all_alerts,
            "total_alerts": len(all_alerts),
            "engines": engines,
        }

    async def _persist_scan_results(
        self,
        project_id: str,
        commit_sha: str,
        scan_runs: list[dict[str, Any]],
        alerts: list[dict[str, Any]],
    ):
        """Persist scan runs and alerts to the database."""
        try:
            for scan_run in scan_runs:
                await self.db.execute(
                    """
                    INSERT INTO scan_runs (id, project_id, commit_sha, engine, status, alert_count, started_at, completed_at, updated_at)
                    VALUES (:id, :project_id, :commit_sha, :engine, :status, :alert_count, now(), now(), now())
                    """,
                    values=scan_run,
                )

            for alert in alerts:
                alert_id = str(uuid4())
                await self.db.execute(
                    """
                    INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end,
                                        raw_severity, message, data_flow_steps, dedup_group_id, current_state,
                                        created_at, updated_at)
                    VALUES (:id, :scan_run_id, :project_id, :rule_id, :cwe, :file, :line_start, :line_end,
                            :raw_severity, :message, :data_flow_steps, :dedup_group_id, 'new', now(), now())
                    """,
                    values={
                        "id": alert_id,
                        "scan_run_id": alert["scan_run_id"],
                        "project_id": project_id,
                        "rule_id": alert["rule_id"],
                        "cwe": alert["cwe"],
                        "file": alert["file"],
                        "line_start": alert["line_start"],
                        "line_end": alert["line_end"],
                        "raw_severity": alert["raw_severity"],
                        "message": alert["message"],
                        "data_flow_steps": alert["data_flow_steps"],
                        "dedup_group_id": alert["dedup_group_id"],
                    },
                )

            logger.info(
                "results_persisted",
                project_id=project_id,
                scan_runs=len(scan_runs),
                alerts=len(alerts),
            )
        except Exception as e:
            logger.error("persistence_failed", error=str(e))
            raise
