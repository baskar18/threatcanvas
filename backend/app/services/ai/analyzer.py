import json
from typing import Optional
from app.services.ai.provider import get_ai_provider
from app.services.stride.engine import (
    get_applicable_categories, get_threat_template, calculate_dread_score
)
from app.models.models import STRIDECategory, RiskLevel

SYSTEM_PROMPT = """You are ThreatCanvas, an expert security analyst specializing in threat modeling.
Your job is to analyze software architecture components and generate detailed, accurate security threats.
Always respond with valid JSON only. No markdown, no explanation outside the JSON.
Be specific, actionable, and accurate. Tailor threats to the exact component type and its connections."""

async def analyze_component_with_ai(
    component: dict,
    connections: list[dict],
    mode: str = "beginner"
) -> list[dict]:
    provider = get_ai_provider()
    component_type = component.get("type", "api")
    component_name = component.get("label", "Component")
    categories = get_applicable_categories(component_type)
    cat_names = [c.value for c in categories]

    prompt = f"""Analyze this architecture component and generate STRIDE threats:

Component: {component_name}
Type: {component_type}
Properties: {json.dumps(component.get('data', {}), indent=2)}
Connected to: {json.dumps([c.get('target_label', c.get('target', '')) for c in connections], indent=2)}
Applicable STRIDE categories: {cat_names}

Generate exactly one threat per STRIDE category that applies to this component type.
Return a JSON array where each object has:
{{
  "stride_category": "one of: {cat_names}",
  "name": "specific threat name (10 words max)",
  "description": "precise technical description (2-3 sentences)",
  "risk_level": "critical|high|medium|low",
  "likelihood": "high|medium|low",
  "business_impact": "business consequence (1-2 sentences)",
  "technical_impact": "technical consequence (1-2 sentences)",
  "mitigation": "specific mitigation steps (2-3 sentences)",
  "abuse_case": "concrete attack scenario (1 sentence)",
  "security_requirement": "SHALL statement for the security requirement",
  "beginner_explanation": {{
    "what_happened": "plain English: what the attacker did (1 sentence, no jargon)",
    "why_care": "why this matters to the business/user (1 sentence)",
    "how_abused": "exactly how an attacker would do this (1 sentence, concrete)",
    "how_fix": "how to fix it in simple terms (1-2 sentences)"
  }}
}}"""

    try:
        raw = await provider.generate(SYSTEM_PROMPT, prompt)
        raw = raw.strip()
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        threats = json.loads(raw)
        return threats if isinstance(threats, list) else []
    except Exception:
        return []

async def generate_component_threats(
    component: dict,
    connections: list[dict],
    mode: str = "beginner"
) -> list[dict]:
    component_type = component.get("type", "api")
    categories = get_applicable_categories(component_type)
    threats = []

    for category in categories:
        template = get_threat_template(category, component_type)
        if template:
            risk_level = template["risk_level"]
            likelihood = template["likelihood"]
            threat = {
                "component_id": component.get("id"),
                "component_name": component.get("label", "Component"),
                "component_type": component_type,
                "stride_category": category.value,
                "name": template["name"],
                "description": template["description"],
                "risk_level": risk_level.value,
                "likelihood": likelihood,
                "dread_score": calculate_dread_score(risk_level, likelihood),
                "business_impact": template["business_impact"],
                "technical_impact": template["technical_impact"],
                "mitigation": template["mitigation"],
                "abuse_case": template["abuse_case"],
                "security_requirement": template["security_requirement"],
                "cwe_id": template.get("cwe_id"),
                "owasp_category": template.get("owasp_category"),
                "beginner_explanation": template.get("beginner", {}),
                "attack_path": generate_attack_path(category, component_type, component.get("label")),
            }
            threats.append(threat)

    if not threats:
        ai_threats = await analyze_component_with_ai(component, connections, mode)
        for t in ai_threats:
            risk = t.get("risk_level", "medium")
            likelihood = t.get("likelihood", "medium")
            try:
                risk_level = RiskLevel(risk)
            except ValueError:
                risk_level = RiskLevel.MEDIUM
            t["component_id"] = component.get("id")
            t["component_name"] = component.get("label", "Component")
            t["component_type"] = component_type
            t["dread_score"] = calculate_dread_score(risk_level, likelihood)
            t["attack_path"] = generate_attack_path(
                STRIDECategory(t.get("stride_category", "tampering")),
                component_type, component.get("label")
            )
            threats.append(t)

    return threats

def generate_attack_path(category: STRIDECategory, component_type: str, component_name: str) -> list[str]:
    paths = {
        STRIDECategory.SPOOFING: [
            "Attacker obtains or forges credentials",
            f"Authenticates as legitimate user against {component_name}",
            "Gains access to protected resources",
            "Exfiltrates data or performs unauthorized actions"
        ],
        STRIDECategory.TAMPERING: [
            "Attacker identifies data input or modification point",
            f"Injects malicious payload targeting {component_name}",
            "Bypasses input validation",
            "Corrupts or modifies target data"
        ],
        STRIDECategory.REPUDIATION: [
            "Attacker performs malicious action",
            "Audit logs are absent, incomplete, or tampered",
            "Attacker denies performing the action",
            "No forensic evidence to refute the claim"
        ],
        STRIDECategory.INFO_DISCLOSURE: [
            "Attacker identifies data exposure vector",
            f"Extracts sensitive data from {component_name}",
            "Exfiltrates data to external location",
            "Uses data for further attacks or monetization"
        ],
        STRIDECategory.DENIAL_OF_SERVICE: [
            "Attacker identifies resource-intensive operation",
            f"Sends high volume of requests to {component_name}",
            "Resources (CPU, memory, DB connections) exhausted",
            "Service becomes unavailable to legitimate users"
        ],
        STRIDECategory.ELEVATION_OF_PRIVILEGE: [
            "Attacker starts with low-privilege access",
            f"Exploits authorization weakness in {component_name}",
            "Accesses functionality reserved for higher privileges",
            "Achieves admin-level control of the system"
        ],
    }
    return paths.get(category, [])
