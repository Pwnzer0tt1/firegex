import { Button, Group, Modal, Notification, Switch, Text } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useState } from "react"
import { ImCross } from "react-icons/im";
import { getErrorMessage, okNotify, resetfiregex } from "../../js/utils";

function ResetModal({ opened, onClose }: { opened: boolean, onClose: () => void }) {
    const form = useForm({ initialValues: { delete_data: false } })
    const [loading, setLoading] = useState(false)
    const [error, setError] = useState<string | null>(null)

    const close = () => {
        setError(null)
        form.reset()
        onClose()
    }

    const submit = async ({ delete_data }: { delete_data: boolean }) => {
        setLoading(true)
        const err = await resetfiregex(delete_data).catch(getErrorMessage)
        setLoading(false)
        if (err) { setError(err); return }
        okNotify("Firegex reset", delete_data ? "Everything has been deleted" : "Rules and filters are in place again")
        close()
    }

    return <Modal size="xl" title="Reset Firegex" opened={opened} onClose={close} closeOnClickOutside={false} centered>
        <Text size="sm">
            Installs the firewall's rules again and restarts the filters of every service.
            Connections going through a proxied service are closed; new ones are accepted
            again as soon as it is back.
        </Text>
        <form onSubmit={form.onSubmit(submit)}>
            <Switch mt="lg" color="red"
                label="Delete all data, including the firewall rules"
                description="Every service, filter and rule is deleted, and the password too: firegex starts over as the first time."
                {...form.getInputProps('delete_data', { type: 'checkbox' })}
            />
            <Group justify="flex-end" mt="xl">
                <Button variant="default" disabled={loading} onClick={close}>Cancel</Button>
                <Button loading={loading} type="submit" color="red">Reset</Button>
            </Group>
        </form>
        {error ? <Notification mt="lg" icon={<ImCross size={14} />} color="red" onClose={() => setError(null)}>
            Error: {error}
        </Notification> : null}
    </Modal>
}

export default ResetModal;
