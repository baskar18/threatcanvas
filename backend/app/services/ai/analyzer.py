import json
from typing import Optional
from app.services.ai.provider import get_ai_provider, ai_available
from app.services.stride.engine import (
    get_applicable_categories, get_threat_template, calculate_dread_score
)
from app.models.models import STRIDECategory, RiskLevel

# Generic, component-agnostic threat per STRIDE category. Used by the rules-only
# engine when a component type has no specific template, so rules mode always
# returns a result and never depends on AI.
GENERIC_THREATS = {
    STRIDECategory.SPOOFING: {
        "name": "Identity spoofing against {component}",
        "description": "An attacker presents forged or stolen credentials to impersonate a legitimate identity interacting with {component}.",
        "business_impact": "Unauthorized access and actions performed under a trusted identity, eroding user trust.",
        "technical_impact": "Authentication bypass, session takeover, abuse of trusted relationships.",
        "mitigation": "Enforce strong authentication (MFA), short-lived signed tokens, and mutual TLS between services.",
        "abuse_case": "An attacker replays a stolen token to act as a trusted client of {component}.",
        "security_requirement": "The system SHALL verify the authenticity of every identity interacting with {component}.",
    },
    STRIDECategory.TAMPERING: {
        "name": "Data tampering on {component}",
        "description": "An attacker modifies data in transit or at rest for {component} because integrity is not enforced.",
        "business_impact": "Corrupted records and untrustworthy data driving incorrect decisions.",
        "technical_impact": "Integrity violation, injection, unauthorized state changes.",
        "mitigation": "Validate and canonicalize all input, sign or checksum critical data, and use TLS for all transport.",
        "abuse_case": "An attacker alters a request parameter to change data {component} relies on.",
        "security_requirement": "The system SHALL detect and reject unauthorized modification of {component} data.",
    },
    STRIDECategory.REPUDIATION: {
        "name": "Action repudiation at {component}",
        "description": "Insufficient or tamperable audit logging lets an actor deny operations performed against {component}.",
        "business_impact": "Disputes cannot be resolved and fraudulent actions cannot be attributed.",
        "technical_impact": "No reliable forensic trail; non-repudiation is broken.",
        "mitigation": "Emit append-only, tamper-evident audit logs with actor, timestamp, and action; ship them off-host.",
        "abuse_case": "A user performs a sensitive action on {component}, then denies it because no log exists.",
        "security_requirement": "The system SHALL record an attributable, tamper-evident log of security-relevant actions on {component}.",
    },
    STRIDECategory.INFO_DISCLOSURE: {
        "name": "Sensitive data exposure from {component}",
        "description": "{component} returns or stores sensitive data without adequate access control or encryption.",
        "business_impact": "Leakage of confidential or regulated data leading to compliance and reputational harm.",
        "technical_impact": "Confidentiality breach, enumeration, secrets exposure.",
        "mitigation": "Apply least-privilege access, encrypt data at rest and in transit, and scrub sensitive fields from responses and errors.",
        "abuse_case": "An attacker requests an object they should not see and {component} returns it.",
        "security_requirement": "The system SHALL restrict access to sensitive {component} data to authorized principals only.",
    },
    STRIDECategory.DENIAL_OF_SERVICE: {
        "name": "Resource exhaustion of {component}",
        "description": "{component} lacks rate limiting or quotas, allowing an attacker to exhaust its resources.",
        "business_impact": "Service unavailability and lost revenue or productivity for legitimate users.",
        "technical_impact": "CPU, memory, or connection exhaustion causing outages.",
        "mitigation": "Apply rate limiting, request quotas, timeouts, and autoscaling with circuit breakers.",
        "abuse_case": "An attacker floods {component} with expensive requests until it stops responding.",
        "security_requirement": "The system SHALL remain available to legitimate users under abusive load on {component}.",
    },
    STRIDECategory.ELEVATION_OF_PRIVILEGE: {
        "name": "Privilege escalation via {component}",
        "description": "Broken or missing authorization on {component} lets a low-privilege actor reach higher-privilege functionality.",
        "business_impact": "Full or partial compromise of the system and the data it protects.",
        "technical_impact": "Authorization bypass, IDOR, administrative takeover.",
        "mitigation": "Enforce server-side authorization on every action, deny by default, and verify object ownership.",
        "abuse_case": "An attacker invokes a privileged operation on {component} without the required role.",
        "security_requirement": "The system SHALL enforce least-privilege authorization for every operation on {component}.",
    },
}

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
    mode: str = "beginner",
    use_ai: bool = False,
) -> list[dict]:
    """Generate threats for one component.

    Two modes, chosen by the per-model user preference:
      - use_ai=True  : AI-first analysis tailored to the component and its
                       connections, with an automatic fall back to the rules
                       engine if AI is unavailable or returns nothing.
      - use_ai=False : deterministic rules engine only. Never calls AI; always
                       returns a result for every applicable STRIDE category.
    """
    if use_ai and ai_available():
        ai_threats = await _ai_threats(component, connections, mode)
        if ai_threats:
            return ai_threats
        # AI failed or returned nothing — degrade gracefully to the rules engine.

    return _rules_threats(component)

def _rules_threats(component: dict) -> list[dict]:
    component_type = component.get("type", "api")
    component_name = component.get("label", "Component")
    categories = get_applicable_categories(component_type)
    threats = []

    for category in categories:
        template = get_threat_template(category, component_type)
        if template:
            risk_level = template["risk_level"]
            likelihood = template["likelihood"]
            threats.append({
                "component_id": component.get("id"),
                "component_name": component_name,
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
                "attack_path": generate_attack_path(category, component_type, component_name),
            })
        else:
            threats.append(_generic_threat(category, component, component_type, component_name))

    return threats

def _generic_threat(category, component: dict, component_type: str, component_name: str) -> dict:
    g = GENERIC_THREATS[category]
    risk_level = RiskLevel.MEDIUM
    likelihood = "medium"
    fmt = lambda s: s.format(component=component_name)
    return {
        "component_id": component.get("id"),
        "component_name": component_name,
        "component_type": component_type,
        "stride_category": category.value,
        "name": fmt(g["name"]),
        "description": fmt(g["description"]),
        "risk_level": risk_level.value,
        "likelihood": likelihood,
        "dread_score": calculate_dread_score(risk_level, likelihood),
        "business_impact": fmt(g["business_impact"]),
        "technical_impact": fmt(g["technical_impact"]),
        "mitigation": fmt(g["mitigation"]),
        "abuse_case": fmt(g["abuse_case"]),
        "security_requirement": fmt(g["security_requirement"]),
        "cwe_id": None,
        "owasp_category": None,
        "beginner_explanation": {},
        "attack_path": generate_attack_path(category, component_type, component_name),
    }

async def _ai_threats(component: dict, connections: list[dict], mode: str) -> list[dict]:
    component_type = component.get("type", "api")
    ai_threats = await analyze_component_with_ai(component, connections, mode)
    threats = []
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
