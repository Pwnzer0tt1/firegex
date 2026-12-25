import { ActionIcon, ActionIconProps, Box, Container, Modal, ScrollArea, Title, Tooltip } from "@mantine/core";
import { useState } from "react";
import { FaBookBookmark } from "react-icons/fa6";
import { FirewallDocs } from "./Firewall/FirewallDocs";
import { ServicesDocs } from "./Services/ServicesDocs";

/** What each page's button opens. */
const DOCS = {
    services: ServicesDocs,
    firewall: FirewallDocs,
}

export const DocsButton = ({ doc, ...props }: { doc: keyof typeof DOCS } & ActionIconProps) => {
    const [open, setOpen] = useState(false);
    const Docs = DOCS[doc]

    return <Box>
        <Tooltip label="Read the documentation">
            <ActionIcon onClick={() => setOpen(true)} size="lg" radius="md" variant="default" aria-label="Documentation" {...props}><FaBookBookmark size="16px" /></ActionIcon>
        </Tooltip>
        <Modal opened={open} onClose={() => setOpen(false)} fullScreen title={
            <Title order={3}>Firegex documentation</Title>
        } scrollAreaComponent={ScrollArea.Autosize}>
            <Container style={{ padding: "1rem", maxWidth: "90vw" }}>
                <Docs />
            </Container>
        </Modal>
    </Box>
}
