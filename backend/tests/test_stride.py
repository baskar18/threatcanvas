import pytest
from app.services.stride.engine import (
    get_applicable_categories, get_threat_template, calculate_dread_score,
    STRIDE_MATRIX, THREAT_TEMPLATES
)
from app.models.models import STRIDECategory, RiskLevel

def test_api_has_all_stride_categories():
    cats = get_applicable_categories("api")
    assert STRIDECategory.SPOOFING in cats
    assert STRIDECategory.TAMPERING in cats
    assert STRIDECategory.DENIAL_OF_SERVICE in cats
    assert STRIDECategory.ELEVATION_OF_PRIVILEGE in cats

def test_database_excludes_spoofing():
    cats = get_applicable_categories("database")
    assert STRIDECategory.SPOOFING not in cats
    assert STRIDECategory.TAMPERING in cats
    assert STRIDECategory.INFO_DISCLOSURE in cats

def test_threat_template_returns_required_fields():
    template = get_threat_template(STRIDECategory.TAMPERING, "database")
    assert template is not None
    assert "name" in template
    assert "description" in template
    assert "mitigation" in template
    assert "security_requirement" in template
    assert "beginner" in template
    assert "what_happened" in template["beginner"]
    assert "how_fix" in template["beginner"]

def test_dread_score_range():
    score = calculate_dread_score(RiskLevel.CRITICAL, "high")
    assert 1.0 <= score <= 10.0

def test_dread_critical_higher_than_low():
    critical = calculate_dread_score(RiskLevel.CRITICAL, "high")
    low = calculate_dread_score(RiskLevel.LOW, "low")
    assert critical > low

def test_all_component_types_have_templates():
    for comp_type in STRIDE_MATRIX:
        cats = get_applicable_categories(comp_type)
        for cat in cats:
            template = get_threat_template(cat, comp_type)
            if template:
                assert "name" in template
                assert "mitigation" in template
