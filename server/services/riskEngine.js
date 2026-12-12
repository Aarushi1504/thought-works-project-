// Explainable Threat Risk Engine: derives 0-100 risk score strictly from documented evidence.

export function evaluateThreatRisk({ type, correlation }) {
  const { summaryMetrics, extractedProfile } = correlation;

  if (summaryMetrics.sourcesSucceeded === 0) {
    return {
      insufficientEvidence: true,
      score: null,
      severity: 'Insufficient Evidence',
      confidence: 'None',
      reasoning:
        'No live intelligence source completed successfully. CyberSentinel X refuses to invent a risk score without verified evidence.',
      breakdown: [],
    };
  }

  const breakdown = [];
  let score = 0;

  if (type === 'cve') {
    const cvss = extractedProfile.cvssScore;
    const hasKev = extractedProfile.exploitationStatus === 'Confirmed Actively Exploited (CISA KEV)';

    if (cvss === null && !hasKev && !extractedProfile.description) {
      return {
        insufficientEvidence: true,
        score: null,
        severity: 'Insufficient Evidence',
        confidence: 'Low',
        reasoning:
          'Sources responded, but neither CVSS severity, CISA KEV status, nor vulnerability details were verified for this identifier.',
        breakdown: [],
      };
    }

    // Factor 1: Published CVSS Severity (max 45 pts)
    if (cvss !== null) {
      const cvssPoints = Math.round((Math.min(10, Math.max(0, cvss)) / 10) * 45);
      score += cvssPoints;
      breakdown.push({
        factor: 'Published CVSS Base Severity',
        points: cvssPoints,
        maxPoints: 45,
        status: 'documented',
        evidence: `CVSS ${cvss}${extractedProfile.publishedSeverity ? ` (${extractedProfile.publishedSeverity})` : ''} documented by NIST NVD.`,
      });
    } else {
      breakdown.push({
        factor: 'Published CVSS Base Severity',
        points: 0,
        maxPoints: 45,
        status: 'unknown',
        evidence: 'CVSS score not available; 0 points assigned (unknown values are not treated as confirmed risk).',
      });
    }

    // Factor 2: Confirmed Exploitation Status (max 35 pts)
    if (hasKev) {
      const ransomBonus = /known/i.test(String(extractedProfile.ransomwareUse || '')) ? 5 : 0;
      const exploitPoints = 30 + ransomBonus;
      score += exploitPoints;
      breakdown.push({
        factor: 'Confirmed Active Exploitation (CISA KEV)',
        points: exploitPoints,
        maxPoints: 35,
        status: 'documented',
        evidence: `Listed in CISA KEV${extractedProfile.kevDateAdded ? ` (added ${extractedProfile.kevDateAdded})` : ''}${ransomBonus ? '; known ransomware campaign use' : ''}.`,
      });
    } else if (extractedProfile.exploitationStatus === 'Not Listed in CISA KEV') {
      breakdown.push({
        factor: 'Confirmed Active Exploitation (CISA KEV)',
        points: 0,
        maxPoints: 35,
        status: 'verified-absent',
        evidence: 'Not listed in CISA KEV catalog at time of check.',
      });
    } else {
      breakdown.push({
        factor: 'Confirmed Active Exploitation (CISA KEV)',
        points: 0,
        maxPoints: 35,
        status: 'unknown',
        evidence: 'CISA KEV status could not be verified; 0 points assigned.',
      });
    }

    // Factor 3: Exposure & Affected Software Breadth (max 12 pts)
    const prodCount = extractedProfile.affectedProducts.length;
    const descLower = String(extractedProfile.description || '').toLowerCase();
    const highExposureSignals =
      /remote code execution|arbitrary code|unauthenticated|without authentication|network/i.test(descLower);
    let exposurePoints = 0;
    if (prodCount > 0) exposurePoints += Math.min(7, prodCount * 2);
    if (highExposureSignals) exposurePoints += 5;
    exposurePoints = Math.min(12, exposurePoints);
    score += exposurePoints;
    breakdown.push({
      factor: 'Exposure & Affected Software Footprint',
      points: exposurePoints,
      maxPoints: 12,
      status: prodCount > 0 || highExposureSignals ? 'documented' : 'unknown',
      evidence:
        prodCount > 0 || highExposureSignals
          ? `${prodCount} affected product entry(s) documented${highExposureSignals ? '; remote/code-execution exposure noted in NVD text' : ''}.`
          : 'No affected product footprint or remote exposure indicators documented.',
    });

    // Factor 4: Evidence Quality & Corroboration (max 8 pts)
    const qualityPoints = Math.min(8, summaryMetrics.sourcesSucceeded * 3);
    score += qualityPoints;
    breakdown.push({
      factor: 'Evidence Quality & Multi-Source Verification',
      points: qualityPoints,
      maxPoints: 8,
      status: 'documented',
      evidence: `${summaryMetrics.sourcesSucceeded} of ${summaryMetrics.sourcesAttempted} authoritative sources verified live.`,
    });
  } else {
    // Domain / URL / IP passive risk scoring
    const urlhausMatch = extractedProfile.urlhausMatch;
    const cisaAdvMatch = correlation.confirmedFacts.some(
      (f) => f.sourceName === 'CISA Advisories' && f.fact.startsWith('Referenced in CISA')
    );

    if (urlhausMatch) {
      const isOnline = /online|active/i.test(String(extractedProfile.urlhausStatus || ''));
      const pts = isOnline ? 55 : 42;
      score += pts;
      breakdown.push({
        factor: 'URLhaus Malware Distribution Evidence',
        points: pts,
        maxPoints: 55,
        status: 'documented',
        evidence: `Indicator matched in URLhaus${extractedProfile.urlhausStatus ? ` (status: ${extractedProfile.urlhausStatus})` : ''}.`,
      });
    } else {
      breakdown.push({
        factor: 'URLhaus Malware Distribution Evidence',
        points: 0,
        maxPoints: 55,
        status: 'verified-absent',
        evidence: 'No active URLhaus malware entry observed during passive check.',
      });
    }

    if (cisaAdvMatch) {
      score += 35;
      breakdown.push({
        factor: 'CISA Cybersecurity Advisory Presence',
        points: 35,
        maxPoints: 35,
        status: 'documented',
        evidence: 'Indicator referenced in official CISA cybersecurity advisories.',
      });
    } else {
      breakdown.push({
        factor: 'CISA Cybersecurity Advisory Presence',
        points: 0,
        maxPoints: 35,
        status: 'verified-absent',
        evidence: 'No direct CISA Cybersecurity Advisory match observed.',
      });
    }

    const qualityPoints = Math.min(10, summaryMetrics.sourcesSucceeded * 5);
    score += qualityPoints;
    breakdown.push({
      factor: 'Passive Evidence Coverage',
      points: qualityPoints,
      maxPoints: 10,
      status: 'documented',
      evidence: `${summaryMetrics.sourcesSucceeded} passive intelligence source(s) checked live.`,
    });
  }

  score = Math.min(100, Math.max(0, score));

  let severity = 'Low';
  if (score >= 80) severity = 'Critical';
  else if (score >= 60) severity = 'High';
  else if (score >= 30) severity = 'Medium';

  const confidence =
    summaryMetrics.sourcesSucceeded >= 2 ? 'High' : summaryMetrics.sourcesSucceeded === 1 ? 'Moderate' : 'Low';

  return {
    insufficientEvidence: false,
    score,
    severity,
    confidence,
    reasoning: `Score ${score}/100 (${severity}) derived exclusively from ${summaryMetrics.sourcesSucceeded} verified live source(s) without extrapolating unverified fields.`,
    breakdown,
  };
}
