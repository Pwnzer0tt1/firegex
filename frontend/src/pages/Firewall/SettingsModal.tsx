import { Button, Card, Group, Modal, Stack, Switch } from '@mantine/core';
import { useEffect, useState } from 'react';
import { FirewallSettings, firewall } from '../../components/Firewall/utils';
import { errorNotify, getErrorMessage, okNotify } from '../../js/utils';

const SWITCHES: { name: keyof FirewallSettings, label: string, description?: string }[] = [
    { name: "keep_rules", label: "Keep rules on firegex shutdown" },
    { name: "allow_loopback", label: "Allow loopback to communicate with itself" },
    { name: "allow_established", label: "Allow established connection (essential to allow opening connection) (Dangerous to disable)" },
    { name: "allow_icmp", label: "Allow icmp packets" },
    { name: "multicast_dns", label: "Allow multicast DNS" },
    { name: "allow_upnp", label: "Allow UPnP protocol" },
    { name: "drop_invalid", label: "Drop invalid packet" },
    { name: "allow_dhcp", label: "Allow DHCP" },
    {
        name: "allow_dnat",
        label: "Leave container traffic to the container runtime",
        description: "Published ports (and any other destination NAT), and what containers send to each other or out: when no rule here matches it, it does not meet the forward policy. Rules in forward mode still apply to it first.",
    },
]

export function SettingsModal({ opened, onClose }: { opened: boolean, onClose: () => void }) {
    // Null until they have been read: saving what a form shows before that would switch
    // everything off.
    const [settings, setSettings] = useState<FirewallSettings | null>(null)
    const [submitting, setSubmitting] = useState(false)

    useEffect(() => {
        if (!opened) return
        setSettings(null)
        firewall.settings().then(setSettings).catch(err => {
            errorNotify("Setting fetch failed!", getErrorMessage(err))
            onClose()
        })
    }, [opened])

    const save = async (values: FirewallSettings) => {
        setSubmitting(true)
        try {
            await firewall.setsettings(values)
            okNotify("Settings updated!", "Settings updated successfully")
            onClose()
        } catch (err) {
            errorNotify("Settings update failed!", getErrorMessage(err))
        }
        setSubmitting(false)
    }

    return <Modal size="xl" title="Change firewall settings" opened={opened} onClose={onClose} closeOnClickOutside={false} centered>
        <Card withBorder radius="md" p="md" bg="transparent" style={{ borderColor: 'var(--fourth_color)' }}>
            <Stack gap="md">
                {SWITCHES.map(({ name, label, description }) => <Switch key={name} label={label} description={description}
                    disabled={!settings} checked={settings?.[name] ?? false}
                    onChange={e => settings && setSettings({ ...settings, [name]: e.currentTarget.checked })} />)}
            </Stack>
        </Card>
        <Group justify="flex-end" mt="md">
            <Button loading={submitting} disabled={!settings} onClick={() => settings && save(settings)}>Save settings</Button>
        </Group>
    </Modal>
}
