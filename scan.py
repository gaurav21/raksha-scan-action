#!/usr/bin/env python3
"""
RAKṢĀ GitHub Action Scanner
Zips workspace, sends to RAKṢĀ API, converts to SARIF, and sets outputs.
"""

import json
import os
import sys
import tempfile
import time
import zipfile
from pathlib import Path
import requests


def create_workspace_zip(workspace_path: str) -> str:
    """Create a ZIP file of the workspace, excluding common unnecessary directories."""
    # Exclusions for common build/cache directories
    exclude_patterns = {
        '.git', '.svn', '.hg',
        'node_modules', '__pycache__', '.pytest_cache',
        'venv', '.venv', 'env', '.env',
        'build', 'dist', '.dist',
        'target', 'bin', 'obj',
        '.idea', '.vscode',
        'coverage', '.coverage',
        'logs', '*.log'
    }
    
    temp_zip = tempfile.NamedTemporaryFile(delete=False, suffix='.zip')
    temp_zip.close()
    
    with zipfile.ZipFile(temp_zip.name, 'w', zipfile.ZIP_DEFLATED) as zf:
        workspace = Path(workspace_path)
        for file_path in workspace.rglob('*'):
            if file_path.is_file():
                # Check if any part of the path should be excluded
                relative_path = file_path.relative_to(workspace)
                should_exclude = False
                
                for part in relative_path.parts:
                    if part in exclude_patterns or part.startswith('.'):
                        should_exclude = True
                        break
                
                if not should_exclude:
                    zf.write(file_path, relative_path)
    
    return temp_zip.name


def convert_to_sarif(raksha_result: dict, workspace_path: str) -> dict:
    """Convert RAKṢĀ result to SARIF format for GitHub Code Scanning."""
    
    # Map RAKṢĀ severities to SARIF levels
    severity_mapping = {
        'critical': 'error',
        'high': 'error', 
        'medium': 'warning',
        'low': 'note',
        'info': 'note'
    }
    
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RAKṢĀ",
                        "fullName": "Avyay RAKṢĀ Security Scanner",
                        "version": "1.0.0",
                        "informationUri": "https://avyay.ai/raksha",
                        "rules": []
                    }
                },
                "results": []
            }
        ]
    }
    
    rule_ids = set()
    
    for finding in raksha_result.get('findings', []):
        rule_id = finding.get('rule_id', 'unknown')
        
        # Add rule definition if not seen before
        if rule_id not in rule_ids:
            rule_ids.add(rule_id)
            sarif["runs"][0]["tool"]["driver"]["rules"].append({
                "id": rule_id,
                "shortDescription": {
                    "text": finding.get('title', 'Security Issue')
                },
                "fullDescription": {
                    "text": finding.get('description', '')
                },
                "defaultConfiguration": {
                    "level": severity_mapping.get(finding.get('severity', 'medium'), 'warning')
                },
                "properties": {
                    "cwe": finding.get('cwe', ''),
                    "owasp": finding.get('owasp', ''),
                    "remediation": finding.get('remediation', ''),
                    "scanner": finding.get('scanner', 'raksha')
                }
            })
        
        # Convert file path to relative from workspace
        file_path = finding.get('file', '')
        if file_path.startswith(workspace_path):
            file_path = os.path.relpath(file_path, workspace_path)
        
        result = {
            "ruleId": rule_id,
            "message": {
                "text": finding.get('title', 'Security vulnerability detected')
            },
            "level": severity_mapping.get(finding.get('severity', 'medium'), 'warning'),
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": file_path,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": finding.get('line', 1),
                            "endLine": finding.get('end_line', finding.get('line', 1)),
                            "startColumn": finding.get('column', 1)
                        }
                    }
                }
            ]
        }
        
        # Add code snippet if available
        if finding.get('code_snippet'):
            result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
                "text": finding['code_snippet']
            }
        
        sarif["runs"][0]["results"].append(result)
    
    return sarif


def set_github_output(name: str, value: str):
    """Set GitHub Actions output variable."""
    github_output = os.environ.get('GITHUB_OUTPUT')
    if github_output:
        with open(github_output, 'a') as f:
            f.write(f"{name}={value}\n")
    else:
        print(f"::set-output name={name}::{value}")


def main():
    # Get environment variables
    api_url = os.environ.get('RAKSHA_API_URL', 'https://raksha-449012790678.asia-southeast1.run.app')
    severity_threshold = os.environ.get('SEVERITY_THRESHOLD', 'high').lower()
    sarif_output_path = os.environ.get('SARIF_OUTPUT', 'raksha-results.sarif')
    workspace_path = os.environ.get('GITHUB_WORKSPACE', '.')
    
    severity_levels = ['info', 'low', 'medium', 'high', 'critical']
    threshold_index = severity_levels.index(severity_threshold) if severity_threshold in severity_levels else 2
    
    print(f"🛡️  RAKṢĀ Security Scan")
    print(f"   API: {api_url}")
    print(f"   Threshold: {severity_threshold}")
    print(f"   Workspace: {workspace_path}")
    print()
    
    try:
        # Create ZIP of workspace
        print("📦 Creating workspace archive...")
        zip_path = create_workspace_zip(workspace_path)
        print(f"   Archive size: {os.path.getsize(zip_path)} bytes")
        
        # Upload to RAKṢĀ
        print("🔍 Uploading to RAKṢĀ for scanning...")
        
        with open(zip_path, 'rb') as f:
            files = {'file': ('workspace.zip', f, 'application/zip')}
            response = requests.post(f"{api_url}/scan/upload", files=files, timeout=300)
        
        # Cleanup temp zip
        os.unlink(zip_path)
        
        if response.status_code != 200:
            print(f"❌ Upload failed: {response.status_code}")
            print(response.text)
            sys.exit(1)
        
        result = response.json()
        
        # Wait for scan completion if needed (though API should return completed results)
        if result.get('status') == 'pending':
            print("⏳ Waiting for scan completion...")
            scan_id = result.get('scan_id')
            for _ in range(30):  # 5 minute timeout
                time.sleep(10)
                status_response = requests.get(f"{api_url}/scan/{scan_id}")
                if status_response.status_code == 200:
                    result = status_response.json()
                    if result.get('status') != 'pending':
                        break
                print("   Still scanning...")
        
        print("✅ Scan completed!")
        
        # Process results
        findings = result.get('findings', [])
        total_findings = len(findings)
        
        # Count by severity
        severity_counts = {sev: 0 for sev in severity_levels}
        for finding in findings:
            sev = finding.get('severity', 'medium')
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        print(f"📊 Findings: {total_findings} total")
        for sev in reversed(severity_levels):
            if severity_counts[sev] > 0:
                print(f"   {sev.capitalize()}: {severity_counts[sev]}")
        
        # Convert to SARIF
        print(f"📝 Writing SARIF to {sarif_output_path}")
        sarif_data = convert_to_sarif(result, workspace_path)
        
        with open(sarif_output_path, 'w') as f:
            json.dump(sarif_data, f, indent=2)
        
        # Set GitHub outputs
        set_github_output('findings_count', str(total_findings))
        set_github_output('critical_count', str(severity_counts['critical']))
        set_github_output('sarif_file', sarif_output_path)
        
        # Check if we should fail based on severity threshold
        should_fail = False
        for i in range(threshold_index, len(severity_levels)):
            if severity_counts[severity_levels[i]] > 0:
                should_fail = True
                break
        
        if should_fail:
            print(f"❌ Failing due to {severity_threshold}+ severity findings")
            sys.exit(1)
        else:
            print("✅ No high-severity findings detected")
    
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()