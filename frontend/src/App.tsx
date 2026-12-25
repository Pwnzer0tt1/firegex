import { Box, Button, Card, Code, Image, Loader, LoadingOverlay, Notification, PasswordInput, Stack, Text, ThemeIcon, Title } from '@mantine/core';
import { useForm } from '@mantine/form';
import { useQueryClient } from '@tanstack/react-query';
import { ReactNode, useEffect, useRef, useState } from 'react';
import { ImCross } from 'react-icons/im';
import { MdCloudOff } from 'react-icons/md';
import { Outlet, Route, Routes } from 'react-router';
import MainLayout from './components/MainLayout';
import { PasswordSend, ServerStatusResponse } from './js/models';
import { useAuthStore, useSystemStore } from './js/store';
import { errorNotify, getErrorMessage, getstatus, HomeRedirector, login, setpassword, socketio } from './js/utils';
import { Firewall } from './pages/Firewall';
import Services from './pages/Services';
import ServiceDetails from './pages/Services/ServiceDetails';

/** How long to wait before asking again a backend that did not answer. */
const RETRY_MS = 1000

/** One card in the middle of an otherwise empty screen. */
const CenteredCard = ({ maxWidth, children }: { maxWidth: number, children: ReactNode }) => (
  <Box style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: "40px 20px" }}>
    <Card withBorder radius="lg" p="xl" style={{ width: "100%", maxWidth, borderColor: 'var(--fourth_color)', backgroundColor: 'var(--fg-surface)' }}>
      {children}
    </Card>
  </Box>
)

const StatusCard = ({ title, description, children }: { title: string, description: string, children?: ReactNode }) => (
  <CenteredCard maxWidth={480}>
    <Stack align="center" gap="md">
      <ThemeIcon size={64} radius="xl" color="red" variant="light">
        <MdCloudOff size={32} />
      </ThemeIcon>
      <Title order={2} ta="center">{title}</Title>
      <Text c="dimmed" ta="center">{description}</Text>
      {children}
    </Stack>
  </CenteredCard>
)

/** Choosing the password the first time, and giving it every other time. */
const PasswordCard = ({ title, button, send }: {
  title: string, button: string,
  /** Resolves to why the password was refused, or to nothing. */
  send: (values: PasswordSend) => Promise<string | undefined>,
}) => {
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const form = useForm({
    initialValues: { password: "" },
    validate: { password: (value) => value !== "" ? null : "Password is required" },
  })

  const submit = async (values: PasswordSend) => {
    setLoading(true)
    setError(await send(values).catch(getErrorMessage) ?? null)
    setLoading(false)
    form.reset()
  }

  return <CenteredCard maxWidth={440}>
    <Stack align="center" gap={2} mb="lg">
      <Image src="/header-logo.png" alt="Firegex logo" w={56} />
      <Title order={2} ta="center" style={{ color: 'var(--fg-text)' }}>Firegex</Title>
      <Text size="xs" c="dimmed">by Pwnzer0tt1</Text>
    </Stack>
    <Title order={5} ta="center" mb="xl" style={{ color: 'var(--text-secondary)', fontWeight: 400 }}>{title}</Title>
    <form onSubmit={form.onSubmit(submit)}>
      <PasswordInput label="Password" placeholder="$3cr3t" {...form.getInputProps('password')} />
      <Button mt="xl" loading={loading} type="submit" fullWidth>{button}</Button>
    </form>
    {error ? <Notification mt="lg" icon={<ImCross size={14} />} color="red" onClose={() => setError(null)}>
      Error: {error}
    </Notification> : null}
  </CenteredCard>
}

function App() {
  const [systemStatus, setSystemStatus] = useState<ServerStatusResponse | null>(null)
  const [reqError, setReqError] = useState<string | null>(null)
  const retry = useRef<number>(undefined)
  const queryClient = useQueryClient()
  const { access_token } = useAuthStore()
  const { setVersion, setAuthDisabled, setSocketConnected } = useSystemStore()

  const getStatus = () => {
    const token = useAuthStore.getState().getAccessToken()
    getstatus().then(res => {
      // Answered for a session that is not this one any more: the new one is asked for
      // by the effect below, and taking this answer would log it out.
      if (useAuthStore.getState().getAccessToken() !== token) return
      setSystemStatus(res)
      setVersion(res.version || "unknown")
      setAuthDisabled(res.auth_disabled === true)
      if (!res.loggined && token) useAuthStore.getState().clearAccessToken()
      setReqError(null)
    }).catch(err => {
      setReqError(getErrorMessage(err))
      // One timer, whoever asked: the socket asks as well each time it fails to connect,
      // and a chain of retries of its own for each of those was a storm of requests that
      // grew for as long as the backend stayed down.
      window.clearTimeout(retry.current)
      retry.current = window.setTimeout(getStatus, RETRY_MS)
    })
  }

  useEffect(() => {
    // Said once for each time the connection is lost, not at every attempt.
    let told = false
    const listeners: Record<string, (...args: any[]) => void> = {
      connect: () => {
        told = false
        // Whatever changed while the channel was down was never announced to this page.
        if (useSystemStore.getState().socketEverConnected) queryClient.invalidateQueries()
        setSocketConnected(true)
      },
      disconnect: (reason: string) => {
        setSocketConnected(false)
        // Hung up on by the backend, which the client takes as final: a password was
        // changed somewhere. Asked again, it lets this session in or says to log in.
        if (reason === "io server disconnect") socketio.connect()
      },
      update: (queryKey: string[]) => queryClient.invalidateQueries({ queryKey }),
      connect_error: (err: Error) => {
        // Not active means refused, not unreachable: the login screen says that one.
        if (access_token && socketio.active && !told) {
          told = true
          errorNotify("Cannot reach the firegex backend", `The page will not update by itself until the connection is back (${err.message}).`)
        }
        getStatus()
      },
    }
    socketio.auth = { token: access_token || "" }
    // Listeners first: a client that connects synchronously would otherwise report
    // "connected" before anybody was listening for it.
    for (const [event, listener] of Object.entries(listeners)) socketio.on(event, listener)
    socketio.connect()
    getStatus()
    return () => {
      for (const [event, listener] of Object.entries(listeners)) socketio.off(event, listener)
      socketio.disconnect()
      setSocketConnected(false)
      window.clearTimeout(retry.current)
    }
  }, [access_token])

  const unreachable = reqError === null ? null
    : <StatusCard title="Can't reach Firegex 🔥" description="The backend isn't responding. Retrying automatically...">
      <Code block style={{ width: "100%", wordBreak: "break-word", backgroundColor: 'var(--secondary_color)' }}>{reqError}</Code>
      <Loader size="sm" />
    </StatusCard>

  if (systemStatus === null) return unreachable ?? <LoadingOverlay visible />

  return <>
    {systemStatus.status === "init"
      ? <PasswordCard key="init" title="Choose the password for access to the firewall 🔒" button="Set Password" send={setpassword} />
      : systemStatus.status !== "run"
        ? <StatusCard title="Unexpected error 🔥" description="Firegex returned an unexpected status. Try reloading the page." />
        : !systemStatus.loggined
          ? <PasswordCard key="login" title="Insert the password to unlock the firewall 🔒" button="Login" send={login} />
          : <Pages />}
    {/* Over the page rather than instead of it: replaced, whatever was being written in
        it — a filter's code, a list of firewall rules — was gone when the backend came
        back from a restart a few seconds later. */}
    {unreachable
      ? <Box style={{ position: "fixed", inset: 0, zIndex: 1000, overflow: "auto", backgroundColor: 'var(--fg-bg)' }}>{unreachable}</Box>
      : null}
  </>
}

const Pages = () => <Routes>
  <Route element={<MainLayout><Outlet /></MainLayout>}>
    <Route path="services" element={<Services><Outlet /></Services>} >
      <Route path=":srv" element={<ServiceDetails />} />
    </Route>
    <Route path="firewall" element={<Firewall />} />
    <Route path="*" element={<HomeRedirector />} />
  </Route>
</Routes>

export default App;
