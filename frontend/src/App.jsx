
import { useEffect, useState } from 'react'
import {
  Shield,
  Activity,
  Server,
  Upload,
  FileSearch,
  RefreshCw,
  Search,
  ChevronRight,
  X,
  Network,
  Globe,
  ListTree,
  CheckCircle,
  AlertCircle,
  LoaderCircle,
} from 'lucide-react'


function App() {
  const [scans, setScans] = useState([])
  const [selectedScan, setSelectedScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [search, setSearch] = useState('')
  const [target, setTarget] = useState('')
  const [targetAuthorized, setTargetAuthorized] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [analyzing, setAnalyzing] = useState(false)
  const [explaining, setExplaining] = useState(false)
  const [compareSelection, setCompareSelection] = useState([])
  const [comparison, setComparison] = useState(null)
  const [token, setToken] = useState(() => localStorage.getItem('nmap-token') || '')
  const [authMode, setAuthMode] = useState('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [scanQuestion, setScanQuestion] = useState('')
  const [scanAnswer, setScanAnswer] = useState('')
  const [activeSection, setActiveSection] = useState('dashboard')
  const [dnsHostname, setDnsHostname] = useState('')
  const [dnsResult, setDnsResult] = useState(null)
  const [dnsError, setDnsError] = useState('')
  const [resolvingDns, setResolvingDns] = useState(false)
  const [subdomainDomain, setSubdomainDomain] = useState('')
  const [subdomainResult, setSubdomainResult] = useState(null)
  const [subdomainError, setSubdomainError] = useState('')
  const [findingSubdomains, setFindingSubdomains] = useState(false)
  const [subdomainAuthorized, setSubdomainAuthorized] = useState(false)

  const authHeaders = () => token ? { Authorization: `Bearer ${token}` } : {}

  async function submitAuth(event) {
    event.preventDefault()
    try {
      setError('')
      const response = await fetch(`/api/auth/${authMode}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Authentication failed.')
      localStorage.setItem('nmap-token', data.access_token)
      setToken(data.access_token)
      setPassword('')
    } catch (err) { setError(err.message) }
  }


  // Load scan history
  async function loadScans({ notify = false } = {}) {
    try {
      setLoading(true)
      setError('')

      const response = await fetch('/api/scans/', { headers: authHeaders() })

      const data = await response.json().catch(() => ({}))
      if (!response.ok) {
        if (response.status === 401) {
          localStorage.removeItem('nmap-token')
          setToken('')
          setScans([])
          throw new Error('Your session expired. Sign in again to refresh scan history.')
        }
        throw new Error(data.detail || 'Could not load scan history.')
      }

      setScans(data.scans || [])
      if (notify) setMessage(`Scan history refreshed. ${data.scans?.length || 0} scans found.`)

    } catch (err) {
      setError(err.message)

    } finally {
      setLoading(false)
    }
  }


  // Load scans when the application starts
  useEffect(() => {
    if (token) loadScans()
  }, [token])

  useEffect(() => {
    if (activeSection === 'network-analysis' && selectedScan) {
      document.getElementById('scan-details')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [activeSection, selectedScan])

  function scrollToSection(section) {
    setActiveSection(section)
    document.getElementById(section)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  async function navigateToNetworkAnalysis() {
    setActiveSection('network-analysis')
    if (selectedScan) return
    if (scans.length) {
      await openScan(scans[0]._id)
      return
    }
    setMessage('No scan results yet. Start an authorized scan or upload an Nmap XML report.')
    document.getElementById('live-scan')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  async function resolveDomain(event) {
    event?.preventDefault()
    const hostname = dnsHostname.trim()
    if (!hostname) return
    setResolvingDns(true)
    setDnsError('')
    setDnsResult(null)
    try {
      const response = await fetch('/api/recon/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ domain: hostname }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.detail || 'DNS lookup failed.')
      setDnsResult(data)
      setDnsHostname(data.hostname)
    } catch (err) {
      setDnsError(err.message || 'Could not resolve this hostname.')
    } finally {
      setResolvingDns(false)
    }
  }

  async function discoverSubdomains(event) {
    event.preventDefault()
    const domain = subdomainDomain.trim()
    if (!domain) return
    setFindingSubdomains(true)
    setSubdomainError('')
    setSubdomainResult(null)
    try {
      const response = await fetch('/api/recon/subdomains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ domain, authorized: subdomainAuthorized }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.detail || 'Subdomain discovery failed.')
      setSubdomainResult(data)
      setSubdomainDomain(data.domain)
      setSubdomainAuthorized(false)
    } catch (err) {
      setSubdomainError(err.message || 'Could not retrieve subdomains.')
    } finally {
      setFindingSubdomains(false)
    }
  }

  async function resolveDiscoveredName(hostname) {
    setDnsHostname(hostname)
    setDnsResult(null)
    setDnsError('')
    setActiveSection('dns-lookup')
    await resolveDomainName(hostname)
    document.getElementById('dns-lookup')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  async function resolveDomainName(hostname) {
    setResolvingDns(true)
    try {
      const response = await fetch('/api/recon/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ domain: hostname }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.detail || 'DNS lookup failed.')
      setDnsResult(data)
      setDnsHostname(data.hostname)
    } catch (err) {
      setDnsError(err.message || 'Could not resolve this hostname.')
    } finally {
      setResolvingDns(false)
    }
  }


  // Upload an Nmap XML report
  async function handleUpload(event) {
    const file = event.target.files?.[0]

    if (!file) return

    if (!file.name.toLowerCase().endsWith('.xml')) {
      setError('Please select an XML file.')
      event.target.value = ''
      return
    }

    const formData = new FormData()
    formData.append('file', file)

    try {
      setUploading(true)
      setError('')
      setMessage('')

      const response = await fetch('/api/scans/upload', {
        method: 'POST',
        headers: authHeaders(),
        body: formData,
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Upload failed.')
      }

      setMessage('Nmap report uploaded successfully!')

      await loadScans()

      if (data.scan?._id) {
        await openScan(data.scan._id)
      }

    } catch (err) {
      setError(err.message)

    } finally {
      setUploading(false)
      event.target.value = ''
    }
  }


  // Start an authorized live Nmap scan
  async function handleLiveScan(event) {
    event.preventDefault()

    const trimmedTarget = target.trim()

    if (!trimmedTarget) {
      setError('Please enter an authorized target IP address.')
      return
    }

    if (!targetAuthorized) {
      setError('Confirm that you own or are authorized to assess this target.')
      return
    }

    try {
      setScanning(true)
      setError('')
      setMessage('')
      setSelectedScan(null)

      const response = await fetch('/api/scans/live', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...authHeaders(),
        },
        body: JSON.stringify({ target: trimmedTarget, authorized: targetAuthorized }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Live scan failed.')
      }

      setMessage('Live Nmap scan completed and saved successfully!')
      setTarget('')
      setTargetAuthorized(false)

      await loadScans()

      if (data.scan?._id) {
        await openScan(data.scan._id)
      }

    } catch (err) {
      setError(err.message || 'An unexpected error occurred during the live scan.')

    } finally {
      setScanning(false)
    }
  }


  // Retrieve one scan
  async function openScan(scanId) {
    try {
      setError('')
      setActiveSection('network-analysis')

      const response = await fetch(`/api/scans/${scanId}`, { headers: authHeaders() })

      if (!response.ok) {
        throw new Error('Could not retrieve scan details.')
      }

      const data = await response.json()

      setSelectedScan(data)

    } catch (err) {
      setError(err.message)
    }
  }

  async function analyzeSelectedScan() {
    if (!selectedScan?._id) return
    try {
      setAnalyzing(true); setError('')
      const response = await fetch(`/api/scans/${selectedScan._id}/analyze`, { method: 'POST', headers: authHeaders() })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Analysis failed.')
      setSelectedScan(data.scan)
      setMessage('Security analysis completed.')
      await loadScans()
    } catch (err) { setError(err.message) } finally { setAnalyzing(false) }
  }

  async function explainSelectedScan() {
    if (!selectedScan?._id) return
    try {
      setExplaining(true); setError('')
      const response = await fetch(`/api/scans/${selectedScan._id}/explain`, { method: 'POST', headers: authHeaders() })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'AI explanation failed.')
      setSelectedScan((current) => ({ ...current, ai_explanation: { ...data.explanation, summary: data.explanation.summary || data.explanation.answer } }))
    } catch (err) { setError(err.message) } finally { setExplaining(false) }
  }

  async function askAboutScan(event) {
    event.preventDefault()
    if (!selectedScan?._id || !scanQuestion.trim()) return
    try {
      setExplaining(true); setError(''); setScanAnswer('')
      const response = await fetch(`/api/scans/${selectedScan._id}/ask`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ question: scanQuestion }) })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Could not answer your question.')
      setScanAnswer(data.answer.answer || data.answer.summary || 'No answer was returned.')
    } catch (err) { setError(err.message) } finally { setExplaining(false) }
  }

  async function compareSelectedScans() {
    if (compareSelection.length !== 2) return
    try {
      const response = await fetch(`/api/scans/compare/${compareSelection[0]}/${compareSelection[1]}`, { headers: authHeaders() })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Comparison failed.')
      setComparison(data)
    } catch (err) { setError(err.message) }
  }


  // Search scans
  const filteredScans = scans.filter((scan) =>
    scan.filename?.toLowerCase().includes(search.toLowerCase())
  ).sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))


  // Calculate dashboard statistics
  const totalHosts = scans.reduce(
    (total, scan) => total + (scan.total_hosts || 0),
    0
  )

  const totalOpenPorts = scans.reduce(
    (total, scan) => total + (scan.total_open_ports || 0),
    0
  )
  const totalFindings = scans.reduce((total, scan) => total + (scan.findings?.length || 0), 0)
  const severityCounts = scans.reduce((counts, scan) => {
    for (const [severity, count] of Object.entries(scan.analysis?.severity_counts || {})) counts[severity] = (counts[severity] || 0) + count
    return counts
  }, {})
  const severityMax = Math.max(1, ...Object.values(severityCounts))


  // Format dates
  function formatDate(date) {
    if (!date) return 'Unknown date'

    return new Date(date).toLocaleString()
  }

  async function downloadPdf() {
    try {
      const response = await fetch(`/api/scans/${selectedScan._id}/report.pdf`, { headers: authHeaders() })
      if (!response.ok) throw new Error('Could not generate report.')
      const url = URL.createObjectURL(await response.blob())
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = `nmap-report-${selectedScan._id}.pdf`; anchor.click(); URL.revokeObjectURL(url)
    } catch (err) { setError(err.message) }
  }

  if (!token) return <div className="flex min-h-screen items-center justify-center bg-slate-950 p-5 text-white"><form onSubmit={submitAuth} className="w-full max-w-md space-y-5 rounded-2xl border border-slate-800 bg-slate-900 p-8"><div><h1 className="text-2xl font-bold">NMAP ANALYZER</h1><p className="mt-2 text-sm text-slate-400">Sign in to your private security workspace.</p></div>{error && <p className="rounded-lg bg-red-500/10 p-3 text-sm text-red-300">{error}</p>}<label className="block text-sm">Email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3" /></label><label className="block text-sm">Password<input type="password" required minLength={10} value={password} onChange={(e) => setPassword(e.target.value)} className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3" /></label><button className="w-full rounded-lg bg-blue-600 p-3 font-semibold">{authMode === 'login' ? 'Sign in' : 'Create account'}</button><button type="button" onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')} className="w-full text-sm text-blue-300">{authMode === 'login' ? 'Create an account' : 'I already have an account'}</button></form></div>


  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">

      {/* Sidebar */}
      <aside className="fixed left-0 top-0 hidden h-screen w-64 border-r border-slate-800 bg-slate-900 p-6 lg:block">

        <div className="mb-12 flex items-center gap-3">
          <div className="rounded-xl bg-blue-600 p-3">
            <Shield size={25} />
          </div>

          <div>
            <h1 className="text-xl font-bold tracking-wide">
              NMAP ANALYZER
            </h1>
            <p className="text-xs text-slate-400">
              AI Security Platform
            </p>
          </div>
        </div>

        <p className="mb-4 text-xs font-semibold uppercase tracking-widest text-slate-500">
          Workspace
        </p>

        <nav aria-label="Workspace" className="space-y-2">
          <button onClick={() => scrollToSection('dashboard')} aria-current={activeSection === 'dashboard' ? 'page' : undefined} className={`flex w-full items-center gap-3 rounded-xl px-4 py-3 text-left ${activeSection === 'dashboard' ? 'bg-blue-600/15 text-blue-400' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>
            <Activity size={19} /><span className="font-medium">Dashboard</span>
          </button>
          <button onClick={() => scrollToSection('scan-history')} aria-current={activeSection === 'scan-history' ? 'page' : undefined} className={`flex w-full items-center gap-3 rounded-xl px-4 py-3 text-left ${activeSection === 'scan-history' ? 'bg-blue-600/15 text-blue-400' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>
            <FileSearch size={19} /><span>Scan History</span>
          </button>
          <button onClick={navigateToNetworkAnalysis} aria-current={activeSection === 'network-analysis' ? 'page' : undefined} className={`flex w-full items-center gap-3 rounded-xl px-4 py-3 text-left ${activeSection === 'network-analysis' ? 'bg-blue-600/15 text-blue-400' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>
            <Network size={19} /><span>Network Analysis</span>
          </button>
          <p className="mb-2 mt-7 px-4 text-xs font-semibold uppercase tracking-widest text-slate-500">Domain Tools</p>
          <button onClick={() => scrollToSection('dns-lookup')} aria-current={activeSection === 'dns-lookup' ? 'page' : undefined} className={`flex w-full items-center gap-3 rounded-xl px-4 py-3 text-left ${activeSection === 'dns-lookup' ? 'bg-blue-600/15 text-blue-400' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>
            <Globe size={19} /><span>DNS Lookup</span>
          </button>
          <button onClick={() => scrollToSection('subdomain-discovery')} aria-current={activeSection === 'subdomain-discovery' ? 'page' : undefined} className={`flex w-full items-center gap-3 rounded-xl px-4 py-3 text-left ${activeSection === 'subdomain-discovery' ? 'bg-blue-600/15 text-blue-400' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>
            <ListTree size={19} /><span>Subdomain Discovery</span>
          </button>
        </nav>

      </aside>


      {/* Main Content */}
      <main id="dashboard" className="scroll-mt-4 lg:ml-64">

        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 bg-slate-900/70 px-6 py-5 lg:px-10">

          <div>
            <h2 className="text-2xl font-bold">
              Security Dashboard
            </h2>

            <p className="mt-1 text-sm text-slate-400">
              Monitor and analyze your Nmap scan results.
            </p>
          </div>

          <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => loadScans({ notify: true })}
            disabled={loading}
            className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button onClick={() => { localStorage.removeItem('nmap-token'); setToken(''); setScans([]); setSelectedScan(null) }} className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300">Sign out</button>
          </div>

        </header>

        <nav aria-label="Workspace" className="flex gap-2 overflow-x-auto border-b border-slate-800 bg-slate-900 px-4 py-2 lg:hidden">
          <button onClick={() => scrollToSection('dashboard')} className="whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">Dashboard</button>
          <button onClick={() => scrollToSection('scan-history')} className="whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">Scan History</button>
          <button onClick={navigateToNetworkAnalysis} className="whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">Network Analysis</button>
          <button onClick={() => scrollToSection('dns-lookup')} className="whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">DNS Lookup</button>
          <button onClick={() => scrollToSection('subdomain-discovery')} className="whitespace-nowrap rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">Subdomains</button>
        </nav>


        <div className="space-y-8 p-6 lg:p-10">

          {/* Error Notification */}
          {error && (
            <div className="flex items-center gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-red-300">

              <AlertCircle size={20} />

              <span className="flex-1 text-sm">
                {error}
              </span>

              <button onClick={() => setError('')}>
                <X size={18} />
              </button>

            </div>
          )}


          {/* Success Notification */}
          {message && (
            <div className="flex items-center gap-3 rounded-xl border border-green-500/30 bg-green-500/10 p-4 text-green-300">

              <CheckCircle size={20} />

              <span className="text-sm">
                {message}
              </span>

              <button onClick={() => setMessage('')}>
                <X size={18} />
              </button>

            </div>
          )}


          {/* Statistics */}
          <section className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">

            <StatCard
              title="Total Scans"
              value={scans.length}
              icon={<Activity />}
            />

            <StatCard
              title="Total Hosts"
              value={totalHosts}
              icon={<Server />}
            />

            <StatCard
              title="Open Ports"
              value={totalOpenPorts}
              icon={<Network />}
            />

            <StatCard
              title="Security Findings"
              value={totalFindings}
              icon={<Shield />}
            />

          </section>

          <section id="network-analysis" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900 p-5"><h3 className="font-semibold">Finding Severity Across Scans</h3><div className="mt-4 space-y-3">{['Critical', 'High', 'Medium', 'Low', 'Informational'].map((severity) => <div key={severity} className="grid grid-cols-[110px_1fr_40px] items-center gap-3 text-xs text-slate-300"><span>{severity}</span><div className="h-2 overflow-hidden rounded bg-slate-800"><div className="h-full rounded bg-blue-500" style={{ width: `${((severityCounts[severity] || 0) / severityMax) * 100}%` }} /></div><span className="text-right">{severityCounts[severity] || 0}</span></div>)}</div></section>

          <section id="dns-lookup" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900 p-6">
            <div className="mb-5 flex items-center gap-3"><Globe className="text-blue-400" /><div><h3 className="text-lg font-bold">DNS Lookup</h3><p className="text-sm text-slate-400">Resolve an authorized hostname to its IPv4 and IPv6 addresses.</p></div></div>
            <form onSubmit={resolveDomain} className="flex flex-wrap gap-3"><input value={dnsHostname} onChange={(event) => setDnsHostname(event.target.value)} placeholder="host.example.com" autoComplete="off" className="min-w-64 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-sm outline-none focus:border-blue-500" /><button disabled={resolvingDns || !dnsHostname.trim()} className="flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-3 text-sm font-semibold disabled:opacity-50">{resolvingDns && <LoaderCircle size={16} className="animate-spin" />}{resolvingDns ? 'Resolving...' : 'Resolve DNS'}</button></form>
            <p className="mt-2 text-xs text-slate-500">DNS lookup accepts any valid hostname and does not scan the host. Live scans are restricted to private or local IP addresses.</p>
            {dnsError && <p role="alert" className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{dnsError}</p>}
            {dnsResult && <div aria-live="polite" className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-sm font-semibold">{dnsResult.hostname}</p><p className="mt-1 text-xs text-slate-400">{dnsResult.message}</p>{dnsResult.addresses.length > 0 && <ul className="mt-3 space-y-2">{dnsResult.addresses.map((address) => <li key={address} className="flex items-center justify-between gap-3 rounded-md bg-slate-900 px-3 py-2 font-mono text-sm"><span>{address}</span><span className="text-xs text-slate-500">{address.includes(':') ? 'IPv6' : 'IPv4'}</span></li>)}</ul>}</div>}
          </section>

          <section id="subdomain-discovery" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900 p-6">
            <div className="mb-5 flex items-center gap-3"><ListTree className="text-purple-400" /><div><h3 className="text-lg font-bold">Subdomain Discovery</h3><p className="text-sm text-slate-400">Find hostnames visible in public Certificate Transparency records.</p></div></div>
            <form onSubmit={discoverSubdomains} className="flex flex-wrap gap-3"><input value={subdomainDomain} onChange={(event) => setSubdomainDomain(event.target.value)} placeholder="example.com" autoComplete="off" className="min-w-64 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-sm outline-none focus:border-blue-500" /><button disabled={findingSubdomains || !subdomainDomain.trim() || !subdomainAuthorized} className="flex items-center gap-2 rounded-lg bg-purple-700 px-4 py-3 text-sm font-semibold disabled:opacity-50">{findingSubdomains && <LoaderCircle size={16} className="animate-spin" />}{findingSubdomains ? 'Searching records...' : 'Find Subdomains'}</button></form>
            <label className="mt-3 flex items-start gap-2 text-sm text-slate-300"><input type="checkbox" checked={subdomainAuthorized} onChange={(event) => setSubdomainAuthorized(event.target.checked)} disabled={findingSubdomains} className="mt-1" /><span>I own this domain or have permission to assess it.</span></label>
            <p className="mt-2 text-xs text-slate-500">No domain list in .env is needed. Results are historical certificate candidates, not a complete list.</p>
            {subdomainError && <p role="alert" className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{subdomainError}</p>}
            {subdomainResult && <div aria-live="polite" className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-4"><div className="flex flex-wrap items-center justify-between gap-2"><p className="font-semibold">{subdomainResult.count} names found for {subdomainResult.domain}</p><span className="text-xs text-slate-500">Source: {subdomainResult.source}</span></div><p className="mt-2 text-xs text-amber-300">{subdomainResult.notice}</p>{subdomainResult.subdomains.length > 0 ? <ul className="mt-3 max-h-96 space-y-2 overflow-y-auto">{subdomainResult.subdomains.map((hostname) => <li key={hostname} className="flex items-center justify-between gap-3 rounded-md bg-slate-900 px-3 py-2"><span className="break-all font-mono text-sm">{hostname}</span><button type="button" onClick={() => resolveDiscoveredName(hostname)} className="shrink-0 rounded border border-slate-700 px-2 py-1 text-xs text-blue-300 hover:bg-slate-800">Resolve</button></li>)}</ul> : <p className="mt-3 text-sm text-slate-400">No certificate names were returned for this domain.</p>}</div>}
          </section>


          {/* Live Scan Section */}
          <section id="live-scan" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900 p-6 lg:p-8">

            <div className="mb-6 flex items-start gap-4">
              <div className="rounded-xl bg-green-600/15 p-3 text-green-400">
                <Network size={26} />
              </div>

              <div>
                <h3 className="text-lg font-bold">
                  Live Network Scan
                </h3>

                <p className="mt-1 text-sm text-slate-400">
                  Run Nmap against an authorized lab machine and save the results automatically.
                </p>
              </div>
            </div>

            <form onSubmit={handleLiveScan} className="space-y-4">
              <div>
                <label
                  htmlFor="scan-target"
                  className="mb-2 block text-sm font-medium text-slate-300"
                >
                  Target IP address
                </label>

                <input
                  id="scan-target"
                  type="text"
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                  placeholder="Example: 192.168.1.10"
                  autoComplete="off"
                  spellCheck="false"
                  disabled={scanning}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white outline-none transition placeholder:text-slate-600 focus:border-blue-500 disabled:cursor-not-allowed disabled:opacity-60"
                />

                <p className="mt-2 text-xs leading-5 text-slate-500">
                  Only private or local IP addresses can be scanned. Enter any such IP; no target list in .env is needed.
                </p>
                <label className="mt-3 flex items-start gap-2 text-sm text-slate-300"><input type="checkbox" checked={targetAuthorized} onChange={(event) => setTargetAuthorized(event.target.checked)} disabled={scanning} className="mt-1" /><span>I own this system or have permission to scan it.</span></label>
              </div>

              <button
                type="submit"
                disabled={scanning || uploading || !target.trim() || !targetAuthorized}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-green-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-green-500 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
              >
                {scanning ? (
                  <>
                    <LoaderCircle size={18} className="animate-spin" />
                    Scanning target...
                  </>
                ) : (
                  <>
                    <Activity size={18} />
                    Start Live Scan
                  </>
                )}
              </button>
            </form>

            {scanning && (
              <div className="mt-5 rounded-lg border border-blue-500/20 bg-blue-500/5 p-4">
                <div className="flex items-center gap-3 text-blue-300">
                  <LoaderCircle size={18} className="animate-spin" />
                  <span className="text-sm font-medium">
                    Nmap is scanning {target}. Please wait...
                  </span>
                </div>
                <p className="mt-2 text-xs text-slate-500">
                  The scan may take a few minutes depending on target availability and network conditions. Keep this page open.
                </p>
              </div>
            )}

          </section>


          {/* Upload Section */}
          <section id="upload-report" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900 p-6 lg:p-8">

            <div className="mb-6">
              <h3 className="text-lg font-bold">
                Upload Nmap Report
              </h3>

              <p className="mt-1 text-sm text-slate-400">
                Upload an XML report generated by Nmap.
              </p>
            </div>

            <label className="flex min-h-48 cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700 bg-slate-950/50 p-6 text-center transition hover:border-blue-500 hover:bg-blue-500/5">

              {uploading ? (
                <LoaderCircle
                  size={40}
                  className="mb-4 animate-spin text-blue-400"
                />
              ) : (
                <div className="mb-4 rounded-xl bg-blue-600/15 p-4 text-blue-400">
                  <Upload size={30} />
                </div>
              )}

              <h4 className="font-semibold">
                {uploading
                  ? 'Uploading report...'
                  : 'Click to select an XML file'}
              </h4>

              <p className="mt-2 text-sm text-slate-500">
                Supported format: .xml
              </p>

              <input
                type="file"
                accept=".xml,application/xml,text/xml"
                className="hidden"
                onChange={handleUpload}
                disabled={uploading}
              />

            </label>

          </section>


          {/* Scan History */}
          <section id="scan-history" className="scroll-mt-6 overflow-hidden rounded-2xl border border-slate-800 bg-slate-900">

            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 p-6">

              <div>
                <h3 className="text-lg font-bold">
                  Scan History
                </h3>

                <p className="mt-1 text-sm text-slate-400">
                  Live scans and uploaded Nmap reports.
                </p>
              </div>

              <div className="relative">

                <Search
                  size={17}
                  className="absolute left-3 top-3 text-slate-500"
                />

                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search reports..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-10 pr-4 text-sm outline-none focus:border-blue-500 sm:w-64"
                />

              </div>

              <button onClick={compareSelectedScans} disabled={compareSelection.length !== 2} className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-40">Compare selected ({compareSelection.length}/2)</button>

            </div>


            {loading ? (

              <div className="flex items-center justify-center gap-3 p-12 text-slate-400">
                <LoaderCircle className="animate-spin" />
                Loading scans...
              </div>

            ) : filteredScans.length === 0 ? (

              <div className="p-12 text-center">

                <FileSearch
                  size={40}
                  className="mx-auto mb-4 text-slate-600"
                />

                <h4 className="font-semibold">
                  No scans found
                </h4>

                <p className="mt-2 text-sm text-slate-500">
                  Run your first live scan or upload an Nmap XML report to get started.
                </p>

              </div>

            ) : (

              <div className="overflow-x-auto">

                <table className="w-full text-left text-sm">

                  <thead className="bg-slate-950/70 text-xs uppercase text-slate-500">
                    <tr>
                      <th className="px-6 py-4">Report</th>
                      <th className="px-3 py-4">Compare</th>
                      <th className="px-6 py-4">Hosts</th>
                      <th className="px-6 py-4">Scan Type</th>
                      <th className="px-6 py-4">Date</th>
                      <th className="px-6 py-4">Action</th>
                    </tr>
                  </thead>

                  <tbody className="divide-y divide-slate-800">

                    {filteredScans.map((scan) => (

                      <tr
                        key={scan._id}
                        className="transition hover:bg-slate-800/50"
                      >

                        <td className="px-6 py-5 font-medium">
                          <div className="flex items-center gap-3">

                            <div className="rounded-lg bg-blue-600/15 p-2 text-blue-400">
                              <FileSearch size={18} />
                            </div>

                            {scan.filename}

                          </div>
                        </td>
                        <td className="px-3 py-5"><input aria-label={`Select ${scan.filename} for comparison`} type="checkbox" checked={compareSelection.includes(scan._id)} onChange={(event) => setCompareSelection((items) => event.target.checked ? (items.length < 2 ? [...items, scan._id] : items) : items.filter((id) => id !== scan._id))} /></td>

                        <td className="px-6 py-5 text-slate-300">
                          {scan.total_hosts}
                        </td>

                        <td className="px-6 py-5">
                          <span className="rounded-full bg-blue-500/10 px-3 py-1 text-xs text-blue-400">
                            {scan.scan_type}
                          </span>
                        </td>

                        <td className="px-6 py-5 text-slate-400">
                          {formatDate(scan.created_at)}
                        </td>

                        <td className="px-6 py-5">

                          <button
                            onClick={() => openScan(scan._id)}
                            className="flex items-center gap-1 text-blue-400 hover:text-blue-300"
                          >
                            View
                            <ChevronRight size={16} />
                          </button>

                        </td>

                      </tr>

                    ))}

                  </tbody>

                </table>

              </div>

            )}

          </section>

          {comparison && <section className="rounded-2xl border border-slate-800 bg-slate-900 p-6">
            <div className="flex justify-between"><h3 className="text-lg font-bold">Scan Comparison</h3><button onClick={() => setComparison(null)} aria-label="Close comparison"><X size={18} /></button></div>
            <p className="mt-3 text-sm text-slate-300">Added services: {comparison.added_services.length} | Removed services: {comparison.removed_services.length} | Added findings: {comparison.added_findings.length} | Removed findings: {comparison.removed_findings.length}</p>
            <div className="mt-3 grid gap-4 md:grid-cols-2"><div><h4 className="font-semibold text-green-400">Added services</h4>{comparison.added_services.map((x, i) => <p key={i} className="text-sm text-slate-400">{x.host} ? {x.port}/{x.protocol} ? {x.service}</p>)}</div><div><h4 className="font-semibold text-amber-400">Removed services</h4>{comparison.removed_services.map((x, i) => <p key={i} className="text-sm text-slate-400">{x.host} ? {x.port}/{x.protocol} ? {x.service}</p>)}</div></div>
            <div className="mt-4 grid gap-4 md:grid-cols-2"><div><h4 className="font-semibold text-green-400">New findings</h4>{comparison.added_findings.map((x, i) => <p key={i} className="text-sm text-slate-400">{x.severity} | {x.title} | {x.host}:{x.port}</p>)}</div><div><h4 className="font-semibold text-amber-400">Removed findings</h4>{comparison.removed_findings.map((x, i) => <p key={i} className="text-sm text-slate-400">{x.severity} | {x.title} | {x.host}:{x.port}</p>)}</div></div>
          </section>}


          {/* Scan Details */}
          {selectedScan && (

            <section id="scan-details" className="scroll-mt-6 rounded-2xl border border-slate-800 bg-slate-900">

              <div className="flex items-center justify-between border-b border-slate-800 p-6">

                <div>
                  <h3 className="text-lg font-bold">
                    Scan Details
                  </h3>

                  <p className="mt-1 text-sm text-slate-400">
                    {selectedScan.filename}
                  </p>
                </div>

                <button
                  onClick={() => setSelectedScan(null)}
                  className="rounded-lg p-2 text-slate-400 hover:bg-slate-800"
                >
                  <X size={20} />
                </button>

              </div>


              <div className="space-y-6 p-6">

                <div className="grid gap-4 sm:grid-cols-3">

                  <DetailCard
                    title="Total Hosts"
                    value={selectedScan.total_hosts}
                  />

                  <DetailCard
                    title="Scan Type"
                    value={selectedScan.scan_type}
                  />

                  <DetailCard
                    title="Uploaded"
                    value={formatDate(selectedScan.created_at)}
                  />

                </div>

                <div className="flex flex-wrap gap-3">
                  <button onClick={analyzeSelectedScan} disabled={analyzing} className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold disabled:opacity-50">{analyzing ? 'Analyzing…' : selectedScan.analysis ? 'Refresh Analysis' : 'Analyze Security'}</button>
                  <button onClick={explainSelectedScan} disabled={explaining || !selectedScan.analysis} className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-50">{explaining ? 'Generating…' : 'AI Explanation'}</button>
                  <button onClick={downloadPdf} className="rounded-lg border border-slate-700 px-4 py-2 text-sm">Download PDF</button>
                </div>

                {selectedScan.analysis && <div className="rounded-xl border border-slate-800 p-5"><h4 className="text-lg font-bold">Security Findings</h4><p className="mt-2 text-sm text-slate-400">{selectedScan.analysis.summary}</p><div className="mt-4 grid gap-3 sm:grid-cols-3">{Object.entries(selectedScan.analysis.severity_counts || {}).map(([severity, count]) => <div key={severity} className="rounded-lg bg-slate-950 p-3 text-sm">{severity}: <strong>{count}</strong></div>)}</div><div className="mt-4 space-y-3">{(selectedScan.findings || []).map((finding, i) => <article key={`${finding.title}-${i}`} className="rounded-lg bg-slate-950 p-4"><div className="flex flex-wrap justify-between gap-2"><h5 className="font-semibold">{finding.title}</h5><span className="text-xs text-blue-300">{finding.severity} · {finding.confidence} confidence</span></div><p className="mt-2 text-sm text-slate-300">{finding.description}</p><p className="mt-2 text-xs text-slate-500">Evidence: {finding.evidence?.host}:{finding.evidence?.port}/{finding.evidence?.protocol} · {finding.verification_status}</p><p className="mt-2 text-sm text-green-300">Recommendation: {finding.recommendation}</p>{finding.cves?.map((cve) => <div key={cve.id} className="mt-2 text-xs text-amber-300"><p><a href={cve.url} target="_blank" rel="noreferrer">Possible {cve.id}</a> ? CVSS {cve.cvss ?? 'N/A'} {cve.severity || ''} ? unverified keyword match</p><p className="mt-1 text-slate-400">{cve.description}</p></div>)}</article>)}</div></div>}

                {selectedScan.ai_explanation && <div className="rounded-xl border border-purple-500/30 bg-purple-500/5 p-5"><h4 className="font-bold text-purple-200">AI Explanation</h4><p className="mt-2 text-sm text-slate-300">{selectedScan.ai_explanation.summary}</p></div>}

                <form onSubmit={askAboutScan} className="rounded-xl border border-slate-800 p-5"><h4 className="font-semibold">Ask about this scan</h4><p className="mt-1 text-xs text-slate-500">AI requests send scan observations to the configured OpenAI API.</p><div className="mt-3 flex flex-wrap gap-3"><input value={scanQuestion} onChange={(e) => setScanQuestion(e.target.value)} maxLength={1000} placeholder="What should I fix first?" className="min-w-64 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" /><button disabled={explaining || !scanQuestion.trim()} className="rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-50">Ask AI</button></div>{scanAnswer && <p className="mt-4 whitespace-pre-wrap text-sm text-slate-300">{scanAnswer}</p>}</form>


                {(selectedScan.hosts || []).map((host, index) => (

                  <div
                    key={`${host.ip_address}-${index}`}
                    className="rounded-xl border border-slate-800 p-5"
                  >

                    <div className="mb-5 flex flex-wrap items-center justify-between gap-3">

                      <div>

                        <h4 className="flex items-center gap-2 font-semibold">
                          <Server size={18} className="text-blue-400" />
                          {host.ip_address}
                        </h4>

                        <p className="mt-1 text-sm text-slate-400">
                          {host.hostname || 'No hostname'}
                        </p>

                      </div>

                      <span className="rounded-full bg-green-500/10 px-3 py-1 text-xs text-green-400">
                        {host.status}
                      </span>

                    </div>


                    <div className="overflow-x-auto">

                      <table className="w-full text-left text-sm">

                        <thead className="text-xs uppercase text-slate-500">
                          <tr>
                            <th className="py-3">Port</th>
                            <th className="py-3">Protocol</th>
                            <th className="py-3">State</th>
                            <th className="py-3">Service</th>
                            <th className="py-3">Version</th>
                          </tr>
                        </thead>

                        <tbody className="divide-y divide-slate-800">

                          {(host.ports || []).map((port, portIndex) => (

                            <tr key={`${port.port}-${portIndex}`}>

                              <td className="py-3 font-medium">
                                {port.port}
                              </td>

                              <td className="py-3 text-slate-400">
                                {port.protocol}
                              </td>

                              <td className="py-3">

                                <span className={
                                  port.state === 'open'
                                    ? 'text-green-400'
                                    : 'text-slate-400'
                                }>
                                  {port.state}
                                </span>

                              </td>

                              <td className="py-3">
                                {port.service || 'Unknown'}
                              </td>

                              <td className="py-3 text-slate-400">
                                {port.product
                                  ? `${port.product} ${port.version || ''}`
                                  : port.version || 'Unknown'}
                              </td>

                            </tr>

                          ))}

                        </tbody>

                      </table>

                    </div>

                  </div>

                ))}

              </div>

            </section>

          )}

        </div>

      </main>

    </div>
  )
}


// Reusable statistic card
function StatCard({ title, value, icon, green = false }) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900 p-6">

      <div className="mb-5 flex items-center justify-between">

        <span className="text-sm text-slate-400">
          {title}
        </span>

        <div className="rounded-lg bg-blue-600/15 p-3 text-blue-400">
          {icon}
        </div>

      </div>

      <h3 className={`text-2xl font-bold ${
        green ? 'text-green-400' : 'text-white'
      }`}>
        {value}
      </h3>

    </div>
  )
}


// Reusable scan detail card
function DetailCard({ title, value }) {
  return (
    <div className="rounded-xl bg-slate-950 p-4">

      <p className="text-sm text-slate-500">
        {title}
      </p>

      <p className="mt-2 break-words font-semibold">
        {value}
      </p>

    </div>
  )
}


export default App
