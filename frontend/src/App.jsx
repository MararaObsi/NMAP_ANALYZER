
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
  const [scanning, setScanning] = useState(false)


  // Load scan history
  async function loadScans() {
    try {
      setLoading(true)
      setError('')

      const response = await fetch('/api/scans/')

      if (!response.ok) {
        throw new Error('Could not load scan history.')
      }

      const data = await response.json()

      setScans(data.scans || [])

    } catch (err) {
      setError(err.message)

    } finally {
      setLoading(false)
    }
  }


  // Load scans when the application starts
  useEffect(() => {
    loadScans()
  }, [])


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

    try {
      setScanning(true)
      setError('')
      setMessage('')
      setSelectedScan(null)

      const response = await fetch('/api/scans/live', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ target: trimmedTarget }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Live scan failed.')
      }

      setMessage('Live Nmap scan completed and saved successfully!')
      setTarget('')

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

      const response = await fetch(`/api/scans/${scanId}`)

      if (!response.ok) {
        throw new Error('Could not retrieve scan details.')
      }

      const data = await response.json()

      setSelectedScan(data)

    } catch (err) {
      setError(err.message)
    }
  }


  // Search scans
  const filteredScans = scans.filter((scan) =>
    scan.filename?.toLowerCase().includes(search.toLowerCase())
  )


  // Calculate dashboard statistics
  const totalHosts = scans.reduce(
    (total, scan) => total + (scan.total_hosts || 0),
    0
  )

  const totalOpenPorts = scans.reduce(
    (total, scan) => total + (scan.total_open_ports || 0),
    0
  )


  // Format dates
  function formatDate(date) {
    if (!date) return 'Unknown date'

    return new Date(date).toLocaleString()
  }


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

        <div className="flex items-center gap-3 rounded-xl bg-blue-600/15 px-4 py-3 text-blue-400">
          <Activity size={19} />
          <span className="font-medium">Dashboard</span>
        </div>

        <div className="mt-4 flex items-center gap-3 px-4 py-3 text-slate-400">
          <FileSearch size={19} />
          <span>Scan History</span>
        </div>

        <div className="mt-4 flex items-center gap-3 px-4 py-3 text-slate-400">
          <Network size={19} />
          <span>Network Analysis</span>
        </div>

        <div className="absolute bottom-6 left-6 right-6 rounded-xl border border-slate-700 p-4">
          <div className="flex items-center gap-2 text-green-400">
            <CheckCircle size={16} />
            <span className="text-sm font-medium">
              Local Development
            </span>
          </div>

          <p className="mt-2 text-xs text-slate-400">
            NMAP ANALYZER is running locally.
          </p>
        </div>

      </aside>


      {/* Main Content */}
      <main className="lg:ml-64">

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

          <button
            onClick={loadScans}
            disabled={loading}
            className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw size={16} />
            Refresh
          </button>

        </header>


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
              title="Database"
              value="Connected"
              icon={<Shield />}
              green
            />

          </section>


          {/* Live Scan Section */}
          <section className="rounded-2xl border border-slate-800 bg-slate-900 p-6 lg:p-8">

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
                  Only scan systems you own or have permission to test. The target must also be listed in the backend NMAP_ALLOWED_TARGETS setting.
                </p>
              </div>

              <button
                type="submit"
                disabled={scanning || uploading || !target.trim()}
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
          <section className="rounded-2xl border border-slate-800 bg-slate-900 p-6 lg:p-8">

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
          <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900">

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


          {/* Scan Details */}
          {selectedScan && (

            <section className="rounded-2xl border border-slate-800 bg-slate-900">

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
