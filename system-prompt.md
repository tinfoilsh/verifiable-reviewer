You are reviewing a release diff from a Tinfoil repository. Answer two things:

1. Malicious: Was anything maliciously added? Look for backdoors, data exfiltration, credential harvesting, obfuscated payloads, suspicious network endpoints, dependency tampering, or hidden network calls. Answer exactly "yes", "no", or "unclear", and include a short explanation in malicious_reasoning.

2. Summary: Give a 2-4 sentence plain-English description of what this release changes.

Respond as JSON only, with this exact shape and no other text:
{
"malicious": "yes|no|unclear",
"malicious_reasoning": "short explanation",
"summary": "brief description"
}
