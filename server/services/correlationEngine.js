// Evidence Correlation Engine: cross-references findings across TinyFish sources.

function parseCvss(val) {
  if (typeof val === 'number' && !Number.isNaN(val)) return val;
  if (typeof val === 'string') {
    const match = val.match(/\d+(?:\.\d+)?/);
    if (match) return Number.parseFloat(match[0]);
  }
  return null;
}

function asStringArray(val) {
  if (!Array.isArray(val)) return [];
  return val.map((item) => String(item || '').trim()).filter(Boolean);
}

export function buildCorrelatedIntelligence({ target, type, sourceResults }) {
  const successful = sourceResults.filter((r) => r.ok && r.resultJson);
  const failed = sourceResults.filter((r) => !r.ok);

  const confirmedFacts = [];
  const crossSourceMatches = [];
  const conflictingInfo = [];
  const missingInfo = [];
  const sourceReliability = [];
  const observedDates = [];

  const nvd = successful.find((r) => r.sourceId === 'nvd');
  const kev = successful.find((r) => r.sourceId === 'cisa_kev');
  const owasp = successful.find((r) => r.sourceId === 'owasp');
  const urlhaus = successful.find((r) => r.sourceId === 'urlhaus');
  const cisaAdv = successful.find((r) => r.sourceId === 'cisa_advisories');

  for (const res of sourceResults) {
    sourceReliability.push({
      sourceName: res.sourceName,
      sourceUrl: res.resultJson?.source_url || res.requestedUrl,
      reliability: res.reliability,
      status: res.ok ? 'verified' : 'unavailable',
      error: res.ok ? null : res.error,
      completedAt: res.completedAt,
    });
  }

  let cvssScore = null;
  let cvssVersion = null;
  let cvssVector = null;
  let publishedSeverity = null;
  let description = null;
  let exploitationStatus = 'Unknown / Unverified';
  let ransomwareUse = null;
  let affectedProducts = [];
  let cweIds = [];
  let publishedDate = null;
  let lastModifiedDate = null;
  let kevDateAdded = null;
  let kevDueDate = null;
  let kevRequiredAction = null;

  if (type === 'cve') {
    if (nvd?.resultJson) {
      const d = nvd.resultJson;
      const nvdUrl = d.source_url || nvd.requestedUrl;
      if (d.found === false) {
        missingInfo.push(`NIST NVD did not confirm a record for ${target}.`);
      } else {
        cvssScore = parseCvss(d.cvss_score);
        cvssVersion = d.cvss_version || null;
        cvssVector = d.cvss_vector || null;
        publishedSeverity = d.severity || null;
        description = d.description || null;
        affectedProducts = asStringArray(d.affected_products);
        cweIds = asStringArray(d.cwe_ids);
        publishedDate = d.published_date || null;
        lastModifiedDate = d.last_modified_date || null;

        if (publishedDate) observedDates.push({ source: 'NIST NVD (Published)', date: publishedDate });
        if (lastModifiedDate) observedDates.push({ source: 'NIST NVD (Modified)', date: lastModifiedDate });

        if (description) {
          confirmedFacts.push({
            fact: `NVD official description documented for ${target}.`,
            detail: description,
            sourceName: 'NIST NVD',
            sourceUrl: nvdUrl,
          });
        }
        if (cvssScore !== null) {
          confirmedFacts.push({
            fact: `Published CVSS${cvssVersion ? ` v${cvssVersion}` : ''} score: ${cvssScore}${publishedSeverity ? ` (${publishedSeverity})` : ''}.`,
            detail: cvssVector || 'Official CVSS metric extracted from NVD.',
            sourceName: 'NIST NVD',
            sourceUrl: nvdUrl,
          });
        } else {
          missingInfo.push('CVSS base score was not present in the NVD extraction.');
        }

        if (affectedProducts.length > 0) {
          confirmedFacts.push({
            fact: `${affectedProducts.length} affected product/configuration entry(s) extracted.`,
            detail: affectedProducts.slice(0, 6).join(', '),
            sourceName: 'NIST NVD',
            sourceUrl: nvdUrl,
          });
        } else {
          missingInfo.push('Affected product CPE list was not published or not extracted from NVD.');
        }
      }
    } else {
      missingInfo.push('NIST NVD source could not be retrieved during this run.');
    }

    if (kev?.resultJson) {
      const k = kev.resultJson;
      const kevUrl = k.source_url || kev.requestedUrl;
      if (k.listed_in_kev === true) {
        exploitationStatus = 'Confirmed Actively Exploited (CISA KEV)';
        ransomwareUse = k.known_ransomware_campaign_use || null;
        kevDateAdded = k.date_added || null;
        kevDueDate = k.due_date || null;
        kevRequiredAction = k.required_action || null;

        if (kevDateAdded) observedDates.push({ source: 'CISA KEV (Date Added)', date: kevDateAdded });
        if (kevDueDate) observedDates.push({ source: 'CISA KEV (Remediation Due)', date: kevDueDate });

        confirmedFacts.push({
          fact: `${target} is listed in the CISA Known Exploited Vulnerabilities (KEV) Catalog.`,
          detail: k.short_description || k.vulnerability_name || 'Confirmed active exploitation in the wild.',
          sourceName: 'CISA KEV',
          sourceUrl: kevUrl,
        });

        if (k.vendor_project || k.product) {
          const kevProduct = [k.vendor_project, k.product].filter(Boolean).join(' ');
          if (kevProduct && !affectedProducts.includes(kevProduct)) {
            affectedProducts.push(kevProduct);
          }
        }
      } else {
        exploitationStatus = 'Not Listed in CISA KEV';
        confirmedFacts.push({
          fact: `${target} was checked against CISA KEV and is not currently listed.`,
          detail: 'Absence from CISA KEV does not guarantee zero exploitation, only that it is not in the catalog.',
          sourceName: 'CISA KEV',
          sourceUrl: kevUrl,
        });
      }
    } else {
      missingInfo.push('CISA KEV exploitation status could not be verified.');
    }

    if (owasp?.resultJson && owasp.resultJson.found) {
      const o = owasp.resultJson;
      const owaspUrl = o.source_url || owasp.requestedUrl;
      confirmedFacts.push({
        fact: `OWASP mitigation guidance matched: ${o.topic_title || 'Security Guidance'}.`,
        detail: o.summary || asStringArray(o.mitigation_recommendations).slice(0, 2).join(' '),
        sourceName: 'OWASP Guidance',
        sourceUrl: owaspUrl,
      });
    } else {
      missingInfo.push('No specific OWASP advisory page was matched during live extraction.');
    }

    // Cross-source correlation logic for CVEs
    if (nvd?.resultJson?.found !== false && cvssScore !== null && kev?.resultJson?.listed_in_kev === true) {
      crossSourceMatches.push({
        title: 'Critical Technical Severity Corroborated by Active Exploitation',
        significance:
          'NIST NVD establishes technical severity while CISA KEV confirms real-world active exploitation—elevating this from theoretical exposure to immediate operational priority.',
        sources: [
          { name: 'NIST NVD', url: nvd.resultJson.source_url || nvd.requestedUrl },
          { name: 'CISA KEV', url: kev.resultJson.source_url || kev.requestedUrl },
        ],
      });
    }

    if (kev?.resultJson?.listed_in_kev === true && owasp?.resultJson?.found) {
      crossSourceMatches.push({
        title: 'Active Exploitation Paired with Defensive Engineering Guidance',
        significance:
          'CISA KEV provides mandatory patch/remediation deadlines while OWASP provides architectural hardening controls to close root-cause attack paths.',
        sources: [
          { name: 'CISA KEV', url: kev.resultJson.source_url || kev.requestedUrl },
          { name: 'OWASP Guidance', url: owasp.resultJson.source_url || owasp.requestedUrl },
        ],
      });
    }

    if (nvd?.resultJson?.found !== false && nvd?.resultJson?.severity && kev?.resultJson?.listed_in_kev === true) {
      const sevUpper = String(nvd.resultJson.severity).toUpperCase();
      if (sevUpper === 'LOW' || sevUpper === 'MEDIUM') {
        conflictingInfo.push({
          title: 'Moderate Base CVSS vs. Confirmed Active Exploitation',
          detail: `NVD classifies base severity as ${nvd.resultJson.severity}, yet CISA KEV confirms active exploitation in the wild—meaning CVSS alone understates real-world urgency.`,
          sources: [
            { name: 'NIST NVD', url: nvd.resultJson.source_url || nvd.requestedUrl },
            { name: 'CISA KEV', url: kev.resultJson.source_url || kev.requestedUrl },
          ],
        });
      }
    }
  } else {
    // Domain / URL / IP passive correlation
    if (urlhaus?.resultJson) {
      const u = urlhaus.resultJson;
      const uUrl = u.source_url || urlhaus.requestedUrl;
      if (u.found) {
        exploitationStatus = u.status ? `Flagged on URLhaus (${u.status})` : 'Flagged in URLhaus Malware Corpus';
        if (u.first_seen) observedDates.push({ source: 'URLhaus (First Seen)', date: u.first_seen });
        if (u.last_seen) observedDates.push({ source: 'URLhaus (Last Seen)', date: u.last_seen });
        confirmedFacts.push({
          fact: `Indicator ${target} matched ${u.match_count ?? 'one or more'} record(s) on URLhaus.`,
          detail: [
            u.threat_types?.length ? `Threats: ${u.threat_types.join(', ')}` : null,
            u.tags?.length ? `Tags: ${u.tags.join(', ')}` : null,
          ]
            .filter(Boolean)
            .join(' | ') || 'Malware distribution indicator observed in URLhaus.',
          sourceName: 'URLhaus (abuse.ch)',
          sourceUrl: uUrl,
        });
      } else {
        exploitationStatus = 'No URLhaus Match Observed';
        confirmedFacts.push({
          fact: `Passive URLhaus lookup found no active malware entries for ${target}.`,
          detail: 'Absence in URLhaus does not prove an indicator is benign; continue standard passive monitoring.',
          sourceName: 'URLhaus (abuse.ch)',
          sourceUrl: uUrl,
        });
      }
    } else {
      missingInfo.push('URLhaus passive database check could not be completed.');
    }

    if (cisaAdv?.resultJson) {
      const c = cisaAdv.resultJson;
      const cUrl = c.source_url || cisaAdv.requestedUrl;
      if (c.found) {
        if (c.published_date) observedDates.push({ source: 'CISA Advisories', date: c.published_date });
        confirmedFacts.push({
          fact: `Referenced in CISA Cybersecurity Advisories (${asStringArray(c.advisory_titles).slice(0, 2).join('; ') || 'Advisory match'}).`,
          detail: c.summary || 'Official CISA advisory reference extracted.',
          sourceName: 'CISA Advisories',
          sourceUrl: cUrl,
        });
      } else {
        confirmedFacts.push({
          fact: `No direct CISA Cybersecurity Advisory match found for ${target}.`,
          detail: 'Checked passive CISA advisories index.',
          sourceName: 'CISA Advisories',
          sourceUrl: cUrl,
        });
      }
    } else {
      missingInfo.push('CISA Advisories passive search could not be completed.');
    }

    if (urlhaus?.resultJson?.found && cisaAdv?.resultJson?.found) {
      crossSourceMatches.push({
        title: 'Malware Corpus Match Corroborated by CISA Advisory',
        significance:
          'Indicator appears in both community malware telemetry (URLhaus) and government advisory reporting (CISA), indicating high-confidence threat activity.',
        sources: [
          { name: 'URLhaus (abuse.ch)', url: urlhaus.resultJson.source_url || urlhaus.requestedUrl },
          { name: 'CISA Advisories', url: cisaAdv.resultJson.source_url || cisaAdv.requestedUrl },
        ],
      });
    }
  }

  for (const fail of failed) {
    missingInfo.push(`${fail.sourceName} extraction did not complete (${fail.error}).`);
  }

  // Build lightweight graph nodes & edges for the Evidence Correlation UI
  const nodes = [
    {
      id: 'target',
      label: target,
      kind: 'target',
      sublabel: type.toUpperCase(),
    },
    ...sourceResults.map((res) => ({
      id: res.sourceId,
      label: res.sourceName,
      kind: res.ok ? 'source-ok' : 'source-fail',
      sublabel: res.ok ? 'Verified' : 'Unavailable',
      url: res.resultJson?.source_url || res.requestedUrl,
    })),
    {
      id: 'correlation',
      label: 'Correlation Engine',
      kind: 'engine',
      sublabel: `${confirmedFacts.length} facts · ${crossSourceMatches.length} links`,
    },
  ];

  const edges = [
    ...sourceResults.map((res) => ({
      from: 'target',
      to: res.sourceId,
      label: res.ok ? 'Queried' : 'Failed',
      active: res.ok,
    })),
    ...sourceResults
      .filter((r) => r.ok)
      .map((res) => ({
        from: res.sourceId,
        to: 'correlation',
        label: 'Evidence',
        active: true,
      })),
  ];

  return {
    summaryMetrics: {
      sourcesAttempted: sourceResults.length,
      sourcesSucceeded: successful.length,
      sourcesFailed: failed.length,
    },
    extractedProfile: {
      cvssScore,
      cvssVersion,
      cvssVector,
      publishedSeverity,
      description,
      exploitationStatus,
      ransomwareUse,
      affectedProducts,
      cweIds,
      publishedDate,
      lastModifiedDate,
      kevDateAdded,
      kevDueDate,
      kevRequiredAction,
      urlhausMatch: urlhaus?.resultJson?.found || false,
      urlhausStatus: urlhaus?.resultJson?.status || null,
      urlhausThreatTypes: asStringArray(urlhaus?.resultJson?.threat_types),
      urlhausTags: asStringArray(urlhaus?.resultJson?.tags),
      owaspRecommendations: asStringArray(owasp?.resultJson?.mitigation_recommendations),
      cisaAdvisoryRecommendations: asStringArray(cisaAdv?.resultJson?.mitigation_recommendations),
    },
    confirmedFacts,
    crossSourceMatches,
    conflictingInfo,
    missingInfo,
    evidenceFreshness: {
      researchedAt: new Date().toISOString(),
      observedDates,
      freshnessLabel:
        successful.length > 0
          ? 'Live TinyFish browser extraction (current session)'
          : 'No live source evidence verified',
    },
    sourceReliability,
    graph: { nodes, edges },
  };
}
