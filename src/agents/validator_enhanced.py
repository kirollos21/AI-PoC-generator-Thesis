"""
Enhanced Validator with Advanced Monitoring

Provides additional validation capabilities:
- Network traffic capture (tcpdump)
- File system monitoring (detect changes)
- Process monitoring (detect spawned processes)
- Enhanced evidence collection
"""

import asyncio
import json
import shlex
import tarfile
import tempfile
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any, Optional

import structlog

logger = structlog.get_logger()


class EnhancedValidator:
    """
    Enhanced validation capabilities for exploit testing.

    Provides advanced monitoring features:
    - Network traffic capture
    - File system monitoring
    - Process monitoring
    - Detailed evidence collection
    """

    def __init__(self, validator_agent):
        """
        Initialize enhanced validator.

        Args:
            validator_agent: Base ValidatorAgent instance
        """
        self.validator = validator_agent
        self.logger = logger.bind(component="enhanced_validator")

    async def execute_with_monitoring(
        self,
        container,
        exploit: dict,
        cve_id: str,
        monitor_network: bool = True,
        monitor_filesystem: bool = True,
        monitor_processes: bool = True,
    ) -> dict:
        """
        Execute exploit with comprehensive monitoring.

        Args:
            container: Docker container
            exploit: Exploit dict with code
            cve_id: CVE identifier
            monitor_network: Enable network traffic capture
            monitor_filesystem: Enable file system monitoring
            monitor_processes: Enable process monitoring

        Returns:
            Enhanced validation results with monitoring data
        """
        self.logger.info(
            "executing_with_monitoring",
            cve_id=cve_id,
            container_id=container.short_id,
            network=monitor_network,
            filesystem=monitor_filesystem,
            processes=monitor_processes,
        )

        monitoring_data = {
            "network_traffic": None,
            "filesystem_changes": None,
            "process_activity": None,
        }

        try:
            # Take pre-execution snapshots
            fs_before = None
            procs_before = None

            if monitor_filesystem:
                try:
                    fs_before = await self._snapshot_filesystem(container)
                except Exception as e:
                    self.logger.warning("filesystem_snapshot_pre_failed", error=str(e))
                    monitor_filesystem = False  # Disable if pre-snapshot fails

            if monitor_processes:
                try:
                    procs_before = await self._snapshot_processes(container)
                except Exception as e:
                    self.logger.warning("process_snapshot_pre_failed", error=str(e))
                    monitor_processes = False  # Disable if pre-snapshot fails

            # Start network capture if enabled (optional)
            network_capture_started = False
            if monitor_network:
                network_capture_started = await self._capture_network_traffic(container)
                if network_capture_started:
                    self.logger.debug("network_monitoring_active")
                else:
                    self.logger.debug("network_monitoring_disabled", note="tcpdump not available")

            # Execute exploit (use base validator - call _basic_execute_exploit to avoid circular call)
            # Pass vuln_type from exploit dict so type-specific success keywords are checked
            result = await self.validator._basic_execute_exploit(
                container,
                exploit,
                cve_id,
                vuln_type=exploit.get("type") or exploit.get("vuln_type"),
            )

            # Stop network capture and retrieve data
            if network_capture_started:
                await asyncio.sleep(2)  # Wait for final packets
                monitoring_data["network_traffic"] = await self._get_network_capture(
                    container
                )

            # Take post-execution snapshots
            if monitor_filesystem and fs_before is not None:
                try:
                    fs_after = await self._snapshot_filesystem(container)
                    monitoring_data["filesystem_changes"] = self._compare_filesystem(
                        fs_before, fs_after
                    )
                except Exception as e:
                    self.logger.warning("filesystem_snapshot_post_failed", error=str(e))

            if monitor_processes and procs_before is not None:
                try:
                    procs_after = await self._snapshot_processes(container)
                    monitoring_data["process_activity"] = self._compare_processes(
                        procs_before, procs_after
                    )
                except Exception as e:
                    self.logger.warning("process_snapshot_post_failed", error=str(e))

            # Enhance result with monitoring data
            result["monitoring"] = monitoring_data
            result["enhanced_evidence"] = self._analyze_monitoring_data(monitoring_data)

            return result

        except Exception as e:
            self.logger.error("monitoring_failed", error=str(e))
            return {
                "success": False,
                "error": str(e),
                "monitoring": monitoring_data,
            }

    async def _capture_network_traffic(self, container) -> bool:
        """
        Start network traffic capture using tcpdump.

        Args:
            container: Docker container

        Returns:
            True if capture started successfully
        """
        try:
            # Check if tcpdump is already installed
            check_result = container.exec_run("which tcpdump")

            if check_result.exit_code != 0:
                # Install tcpdump (try apt-get first, then apk for Alpine)
                self.logger.debug("installing_tcpdump", container_id=container.short_id)

                # Try apt-get (Debian/Ubuntu) - suppress output
                install_result = container.exec_run(
                    "apt-get update -qq 2>&1 && apt-get install -y -qq tcpdump 2>&1",
                    detach=False
                )

                if install_result.exit_code != 0:
                    # Try apk (Alpine)
                    install_result = container.exec_run(
                        "apk add --quiet tcpdump 2>&1",
                        detach=False
                    )

                    if install_result.exit_code != 0:
                        # tcpdump installation is optional, not critical
                        self.logger.debug(
                            "tcpdump_unavailable",
                            container_id=container.short_id,
                            note="Network monitoring disabled - tcpdump not installable"
                        )
                        return False

            # Verify tcpdump is now available
            verify_result = container.exec_run("which tcpdump")
            if verify_result.exit_code != 0:
                self.logger.warning("tcpdump_not_available", container_id=container.short_id)
                return False

            # Start tcpdump in background
            tcpdump_cmd = "nohup tcpdump -i any -w /tmp/traffic.pcap -c 1000 >/dev/null 2>&1 &"
            tcpdump_result = container.exec_run(tcpdump_cmd, detach=False)

            self.logger.debug("network_capture_started", container_id=container.short_id)
            return True

        except Exception as e:
            self.logger.warning("network_capture_failed", error=str(e))
            return False

    async def _get_network_capture(self, container) -> dict:
        """
        Retrieve network capture data.

        Args:
            container: Docker container

        Returns:
            Network traffic analysis
        """
        try:
            # Kill tcpdump
            container.exec_run("pkill tcpdump", detach=False)

            await asyncio.sleep(1)

            # Check if capture file exists
            result = container.exec_run("test -f /tmp/traffic.pcap && echo exists")

            if not result.output or b"exists" not in result.output:
                return {"captured": False, "reason": "No capture file"}

            # Get file size
            size_result = container.exec_run("stat -f %z /tmp/traffic.pcap 2>/dev/null || stat -c %s /tmp/traffic.pcap 2>/dev/null")

            file_size = 0
            if size_result.output:
                try:
                    file_size = int(size_result.output.decode().strip())
                except:
                    pass

            # Get packet count using tcpdump
            count_result = container.exec_run(
                "tcpdump -r /tmp/traffic.pcap 2>/dev/null | wc -l"
            )

            packet_count = 0
            if count_result.output:
                try:
                    packet_count = int(count_result.output.decode().strip())
                except:
                    pass

            # Get basic packet summary
            summary_result = container.exec_run(
                "tcpdump -qn -r /tmp/traffic.pcap 2>/dev/null | head -20"
            )

            summary = ""
            if summary_result.output:
                summary = summary_result.output.decode()[:500]

            return {
                "captured": True,
                "file_size_bytes": file_size,
                "packet_count": packet_count,
                "summary": summary,
                "file_path": "/tmp/traffic.pcap",
            }

        except Exception as e:
            self.logger.error("get_network_capture_failed", error=str(e))
            return {"captured": False, "error": str(e)}

    async def _snapshot_filesystem(self, container) -> dict:
        """
        Take filesystem snapshot.

        Args:
            container: Docker container

        Returns:
            Filesystem snapshot data
        """
        try:
            # Get list of files in common directories
            result = container.exec_run(
                "find /tmp /var/tmp /home 2>/dev/null | head -100"
            )

            files = []
            if result.output:
                files = result.output.decode().strip().split("\n")

            # Get file checksums for tracking changes
            checksums = {}
            for file_path in files[:50]:  # Limit to first 50
                if file_path and file_path.strip():
                    # Properly escape file path for shell
                    escaped_path = shlex.quote(file_path)
                    chksum_result = container.exec_run(
                        f"md5sum {escaped_path} 2>/dev/null || echo 'skip'"
                    )
                    if chksum_result.output and b"skip" not in chksum_result.output:
                        try:
                            checksum = chksum_result.output.decode().split()[0]
                            checksums[file_path] = checksum
                        except:
                            pass

            return {
                "timestamp": datetime.now().isoformat(),
                "files": files,
                "checksums": checksums,
            }

        except Exception as e:
            self.logger.error("filesystem_snapshot_failed", error=str(e))
            return {"files": [], "checksums": {}}

    def _compare_filesystem(self, before: dict, after: dict) -> dict:
        """
        Compare filesystem snapshots.

        Args:
            before: Before snapshot
            after: After snapshot

        Returns:
            Filesystem changes
        """
        before_files = set(before.get("files", []))
        after_files = set(after.get("files", []))

        new_files = list(after_files - before_files)
        deleted_files = list(before_files - after_files)

        # Check for modified files
        modified_files = []
        before_checksums = before.get("checksums", {})
        after_checksums = after.get("checksums", {})

        for file_path in before_checksums:
            if file_path in after_checksums:
                if before_checksums[file_path] != after_checksums[file_path]:
                    modified_files.append(file_path)

        return {
            "new_files": new_files[:20],  # Limit output
            "deleted_files": deleted_files[:20],
            "modified_files": modified_files[:20],
            "total_changes": len(new_files) + len(deleted_files) + len(modified_files),
        }

    async def _snapshot_processes(self, container) -> dict:
        """
        Take process snapshot.

        Args:
            container: Docker container

        Returns:
            Process snapshot data
        """
        try:
            # Get process list
            result = container.exec_run("ps aux")

            processes = []
            if result.output:
                lines = result.output.decode().strip().split("\n")[1:]  # Skip header
                for line in lines:
                    parts = line.split(None, 10)
                    if len(parts) >= 11:
                        processes.append({
                            "user": parts[0],
                            "pid": parts[1],
                            "cpu": parts[2],
                            "mem": parts[3],
                            "command": parts[10],
                        })

            return {
                "timestamp": datetime.now().isoformat(),
                "processes": processes,
                "count": len(processes),
            }

        except Exception as e:
            self.logger.error("process_snapshot_failed", error=str(e))
            return {"processes": [], "count": 0}

    def _compare_processes(self, before: dict, after: dict) -> dict:
        """
        Compare process snapshots.

        Args:
            before: Before snapshot
            after: After snapshot

        Returns:
            Process activity changes
        """
        before_pids = {p["pid"]: p for p in before.get("processes", [])}
        after_pids = {p["pid"]: p for p in after.get("processes", [])}

        new_processes = []
        for pid, proc in after_pids.items():
            if pid not in before_pids:
                new_processes.append(proc)

        terminated_processes = []
        for pid, proc in before_pids.items():
            if pid not in after_pids:
                terminated_processes.append(proc)

        return {
            "new_processes": new_processes[:10],  # Limit output
            "terminated_processes": terminated_processes[:10],
            "total_new": len(new_processes),
            "total_terminated": len(terminated_processes),
        }

    def _analyze_monitoring_data(self, monitoring: dict) -> dict:
        """
        Analyze monitoring data for evidence.

        Args:
            monitoring: Monitoring data dict

        Returns:
            Enhanced evidence analysis
        """
        evidence = {
            "network_activity_detected": False,
            "filesystem_modified": False,
            "new_processes_spawned": False,
            "suspicious_indicators": [],
        }

        # Check network activity
        network = monitoring.get("network_traffic")
        if network and network.get("captured"):
            if network.get("packet_count", 0) > 0:
                evidence["network_activity_detected"] = True
                evidence["suspicious_indicators"].append(
                    f"Network traffic: {network.get('packet_count')} packets"
                )

        # Check filesystem changes
        fs_changes = monitoring.get("filesystem_changes")
        if fs_changes:
            if fs_changes.get("total_changes", 0) > 0:
                evidence["filesystem_modified"] = True
                evidence["suspicious_indicators"].append(
                    f"Filesystem: {fs_changes.get('total_changes')} changes"
                )

                # Highlight new files
                new_files = fs_changes.get("new_files", [])
                if new_files:
                    evidence["suspicious_indicators"].append(
                        f"New files: {', '.join(new_files[:5])}"
                    )

        # Check process activity
        proc_activity = monitoring.get("process_activity")
        if proc_activity:
            if proc_activity.get("total_new", 0) > 0:
                evidence["new_processes_spawned"] = True
                evidence["suspicious_indicators"].append(
                    f"New processes: {proc_activity.get('total_new')}"
                )

                # Highlight suspicious commands
                new_procs = proc_activity.get("new_processes", [])
                for proc in new_procs[:3]:
                    cmd = proc.get("command", "")
                    if any(word in cmd.lower() for word in ["sh", "bash", "nc", "wget", "curl"]):
                        evidence["suspicious_indicators"].append(
                            f"Suspicious process: {cmd[:50]}"
                        )

        return evidence
