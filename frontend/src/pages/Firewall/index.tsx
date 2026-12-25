import { ActionIcon, Box, Button, Card, Group, LoadingOverlay, rem, SegmentedControl, Space, Stack, Switch, Text, TextInput, Title, Tooltip, useMantineTheme } from "@mantine/core"
import { DragDropContext, Draggable, Droppable } from '@hello-pangea/dnd';
import { useListState, useMediaQuery } from '@mantine/hooks';
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { BsPlusLg, BsTrashFill } from "react-icons/bs"
import { ImCheckmark, ImCross } from "react-icons/im";
import { IoSettingsSharp } from "react-icons/io5";
import { LuArrowBigRightDash } from "react-icons/lu"
import { TbGripVertical, TbReload } from "react-icons/tb";
import { TiTick } from "react-icons/ti";
import { DocsButton } from "../../components/DocsButton";
import { ActionTypeSelector } from "../../components/Firewall/ActionTypeSelector";
import { ModeSelector } from "../../components/Firewall/ModeSelector";
import { ProtocolSelector } from "../../components/Firewall/ProtocolSelector";
import { ActionType, Protocol, Rule, RuleInfo, RuleMode, Table as NFTables, firewall, firewallRulesQuery } from "../../components/Firewall/utils";
import { InterfaceInput } from "../../components/InterfaceInput";
import { OnOffButton } from "../../components/OnOffButton";
import { PortRangeInput } from "../../components/PortInput";
import { Chip } from "../../components/Shell/ui";
import YesNoModal from "../../components/YesNoModal";
import { errorNotify, getErrorMessage, makeid, okNotify } from "../../js/utils";
import { SettingsModal } from "./SettingsModal";

const customInt = [
  { value: "0.0.0.0/0", netint: "ANY IPv4", label: "0.0.0.0/0" },
  { value: "::/0", netint: "ANY IPv6", label: "::/0" },
  { value: "", netint: "ANY", label: "ANY" }
]

const normalizePortFrom = (p: number) => (p >= 1 && p <= 65535 ? p : 1)
const normalizePortTo = (p: number) => (p >= 1 && p <= 65535 ? p : 65535)
const formatPortRange = (from: number, to: number) => (from === to ? `${from}` : `${from}-${to}`)

const parsePort = (s?: string) => {
  const n = s ? parseInt(s, 10) : NaN
  return Number.isFinite(n) && n >= 1 && n <= 65535 ? n : null
}
/** What a port box says, as `[from, to]`: blank is every port, `80` and `80-` are 80. */
const parsePortRange = (v: string): [number, number] => {
  const elements = v.split("-")
  const p0 = parsePort(elements[0])
  const p1 = parsePort(elements[1]) ?? p0
  return [p0 ?? 1, p1 ?? 65535]
}

/** A rule as this page holds it: `rule_id` is the page's own, for React and the drag. */
type EditedRule = Rule & { rule_id: string }

const editable = (rule: Rule): EditedRule => ({
  rule_id: makeid(30),
  ...rule,
  port_src_from: normalizePortFrom(rule.port_src_from),
  port_src_to: normalizePortTo(rule.port_src_to),
  port_dst_from: normalizePortFrom(rule.port_dst_from),
  port_dst_to: normalizePortTo(rule.port_dst_to),
})

const stored = ({ rule_id, ...rule }: EditedRule): Rule => rule

/** One end of a rule: the address it is about and, where the protocol has them, its ports. */
function RuleEnd({ rule, end, onUpdate, placeholder }: {
  rule: EditedRule,
  end: "src" | "dst",
  onUpdate: (patch: Partial<Rule>) => void,
  placeholder: string,
}) {
  const address = rule[end]
  const from = normalizePortFrom(rule[`port_${end}_from`])
  const to = normalizePortTo(rule[`port_${end}_to`])
  const portless = rule.proto === Protocol.ANY

  const [enabled, setEnabled] = useState(from !== 1 || to !== 65535)
  const [text, setText] = useState(formatPortRange(from, to))

  const setPorts = ([from, to]: [number, number]) =>
    onUpdate({ [`port_${end}_from`]: from, [`port_${end}_to`]: to })

  // Re-synced only when the text no longer says what the rule holds (a reorder, a
  // reload). Rewriting it on every keystroke erased the `-` of a range being typed, and
  // turned the port off the moment the field was cleared.
  useEffect(() => {
    const [typedFrom, typedTo] = parsePortRange(text)
    if (typedFrom === from && typedTo === to) return
    setEnabled(from !== 1 || to !== 65535)
    setText(formatPortRange(from, to))
  }, [rule.rule_id, from, to])

  const presets = customInt.some(v => v.value === address)
    ? customInt : [{ value: address, netint: "SELECTED", label: address }, ...customInt]

  return <>
    <InterfaceInput
      initialCustomInterfaces={presets}
      value={address}
      onChange={v => onUpdate({ [end]: v ?? "" })}
      placeholder={placeholder}
      includeInterfaceNames
    />
    <Group gap="xs" wrap="nowrap">
      <OnOffButton value={enabled} onClick={() => {
        setEnabled(!enabled)
        setPorts(enabled ? [1, 65535] : parsePortRange(text))
      }} size="lg" disabled={portless} variant="light" />
      <PortRangeInput
        value={text}
        onChange={v => {
          setText(v.target.value)
          setPorts(parsePortRange(v.target.value))
        }}
        disabled={!enabled || portless}
        error={enabled && !portless && !text}
        style={{ flex: 1 }}
      />
    </Group>
  </>
}

function FirewallRuleRow({ item, visibleIndex, isMedium, onRemove, onUpdate }: {
  item: EditedRule,
  visibleIndex: number,
  isMedium: boolean,
  onRemove: () => void,
  onUpdate: (patch: Partial<Rule>) => void,
}) {
  const theme = useMantineTheme();

  return (
    <Draggable index={visibleIndex} draggableId={item.rule_id}>
      {(provided, snapshot) => (
        <Card
          ref={provided.innerRef}
          {...provided.draggableProps}
          withBorder
          radius="md"
          p="md"
          mb="md"
          bg="transparent"
          style={{
            // not the `w` prop: Mantine's style props would beat the width dnd measures, and
            // `100%` against a `position: fixed` card resolves to the viewport, not the list
            width: '100%',
            transition: 'border-color 0.2s ease',
            // dnd puts the drag transform/transition in here: it has to win over our defaults
            ...provided.draggableProps.style,
            borderColor: snapshot.isDragging ? 'var(--accent-color)' : 'var(--fourth_color)',
          }}
        >
          <Group wrap="nowrap" align="flex-start" gap="sm">
            <Box {...provided.dragHandleProps} style={{ display: 'flex', alignItems: 'center', height: rem(36) }}>
              <TbGripVertical style={{ width: rem(20), height: rem(20), color: 'var(--text-secondary)' }} />
            </Box>
            <Stack gap="sm" style={{ flex: 1, minWidth: 0 }}>
              <Group wrap="nowrap" gap="sm">
                <Switch
                  checked={item.active}
                  onChange={() => onUpdate({ active: !item.active })}
                  color="teal"
                  size="lg"
                  thumbIcon={
                    item.active ? (
                      <ImCheckmark
                        style={{ width: rem(12), height: rem(12) }}
                        color={theme.colors.teal[6]}
                      />
                    ) : (
                      <ImCross
                        style={{ width: rem(12), height: rem(12) }}
                        color={theme.colors.red[6]}
                      />
                    )
                  }
                />
                <ActionIcon color="red" onClick={onRemove} size="lg" radius="md" variant="filled"><BsTrashFill size={18} /></ActionIcon>
                <TextInput value={item.name} onChange={(v) => onUpdate({ name: v.target.value })} style={{ flex: 1 }} />
              </Group>

              <Group wrap={isMedium ? "nowrap" : "wrap"} align="flex-start" gap="md">
                <Stack gap="xs" style={{ flex: 1, minWidth: isMedium ? 0 : "100%" }}>
                  <RuleEnd rule={item} end="src" onUpdate={onUpdate} placeholder="Any source" />
                </Stack>

                <Box style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', alignSelf: isMedium ? 'stretch' : 'center', padding: isMedium ? '28px 0 0' : '4px 0' }}>
                  <LuArrowBigRightDash size={22} color="var(--text-secondary)" style={isMedium ? undefined : { transform: 'rotate(90deg)' }} />
                </Box>

                <Stack gap="xs" style={{ flex: 1, minWidth: isMedium ? 0 : "100%" }}>
                  <RuleEnd rule={item} end="dst" onUpdate={onUpdate} placeholder="Any destination" />
                </Stack>
              </Group>

              <Group gap="xs" wrap="wrap">
                <ModeSelector
                  value={item.mode}
                  onChange={(value) => onUpdate({ mode: value as RuleMode })}
                  style={{ flexGrow: 1, minWidth: rem(160) }}
                  table={item.table}
                />
                <ProtocolSelector
                  value={item.proto}
                  onChange={(value) => onUpdate({
                    proto: value as Protocol,
                    // A protocol without ports: whatever was set would be stored and never read.
                    ...(value === Protocol.ANY
                      ? { port_src_from: 1, port_src_to: 65535, port_dst_from: 1, port_dst_to: 65535 }
                      : {}),
                  })}
                  style={{ flexGrow: 1, minWidth: rem(160) }}
                />
                <ActionTypeSelector
                  value={item.action}
                  onChange={(value) => onUpdate({ action: value as ActionType })}
                  style={{ flexGrow: 1, minWidth: rem(160) }}
                />
              </Group>
            </Stack>
          </Group>
        </Card>
      )}
    </Draggable>
  )
}

export const Firewall = () => {

  const [currentPolicy, setCurrentPolicy] = useState<ActionType>(ActionType.ACCEPT)
  const queryClient = useQueryClient()
  const rules = firewallRulesQuery()
  const [state, handlers] = useListState<EditedRule>([]);
  const [enableFwModal, setEnableFwModal] = useState(false)
  const [applyChangeModal, setApplyChangeModal] = useState(false)
  const [settingsModal, setSettingsModal] = useState(false)
  const [selectedTab, setSelectedTab] = useState<NFTables>(NFTables.FILTER)
  const isMedium = useMediaQuery(`(min-width: 950px)`) ?? true

  useEffect(() => {
    if (rules.isError)
      errorNotify("Firewall Update failed!", getErrorMessage(rules.error))
  }, [rules.isError])

  /** Put what the server holds in the page, over whatever was being edited. */
  const load = (info: RuleInfo) => {
    setCurrentPolicy(info.policy)
    handlers.setState(info.rules.map(editable))
  }

  // Only when what is stored changed. Every fetch used to do it — enabling the firewall
  // or saving its settings is enough for one, from any browser — and took the edits not
  // applied yet with it. A fetch that finds the same rules hands back the same object.
  useEffect(() => {
    if (rules.data) load(rules.data)
  }, [rules.data?.rules, rules.data?.policy])

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["firewall"] })
  const reload = () => rules.refetch().then(({ data }) => { if (data) load(data) })

  // Without them there is nothing to edit: an empty page looked like an empty firewall,
  // and applying it would have made it one.
  if (!rules.data) return rules.isError
    ? <Stack align="center" py="xl">
      <Text c="dimmed">The firewall rules could not be loaded.</Text>
      <Button variant="default" leftSection={<TbReload size={16} />} loading={rules.isFetching} onClick={refresh}>Try again</Button>
    </Stack>
    : <LoadingOverlay visible />

  const fwEnabled = rules.data.enabled
  const blocksByDefault = currentPolicy !== ActionType.ACCEPT
  const valuesChanged = rules.data.policy !== currentPolicy
    || JSON.stringify(rules.data.rules) !== JSON.stringify(state.map(stored))

  /** One change, and what to say about it. Resolves to whether it went through. */
  const run = async (what: () => Promise<unknown>, failure: string, success: [string, string]) => {
    try {
      await what()
    } catch (e) {
      errorNotify(failure, getErrorMessage(e))
      return false
    }
    okNotify(...success)
    refresh()
    return true
  }

  const applyRules = async () => {
    const applied = await run(
      () => firewall.ruleset({ rules: state.map(stored), policy: currentPolicy }),
      "Firewall rules apply failed!", ["Firewall rules applied", "The firewall rules have been applied"])
    // As they were stored: `10.0.0.1` comes back as `10.0.0.1/32`, and left as typed it
    // would go on counting as a change nobody has applied.
    if (applied) await reload()
    return applied
  }

  const enableFirewall = async () => {
    if (valuesChanged && !await applyRules()) return
    await run(firewall.enable, "Firewall enable failed!", ["Firewall enabled", "The firewall has been enabled"])
  }

  const switchState = () => {
    if (fwEnabled)
      run(firewall.disable, "Firewall disable failed!", ["Firewall disabled", "The firewall has been disabled"])
    else if (blocksByDefault || valuesChanged)
      setEnableFwModal(true)
    else
      enableFirewall()
  }

  const applyChanges = () => {
    if (fwEnabled && rules.data.policy === ActionType.ACCEPT && blocksByDefault)
      setApplyChangeModal(true)
    else
      applyRules()
  }

  const emptyRuleAdd = () => {
    handlers.insert(0, editable({
      active: true,
      name: "Rule name",
      proto: Protocol.TCP,
      src: "",
      dst: "",
      port_src_from: 1,
      port_dst_from: 8080,
      port_src_to: 65535,
      port_dst_to: 8080,
      action: ActionType.ACCEPT,
      mode: RuleMode.IN,
      table: selectedTab
    }))
  }

  // Draggable indexes must be contiguous inside a Droppable, so the visible rules are
  // re-indexed for the tab while keeping their position in `state` for the actual edits.
  const visibleRules = state
    .map((item, index) => ({ item, index }))
    .filter(({ item }) => item.table === selectedTab)

  const items = visibleRules.map(({ item, index }, visibleIndex) => (
    <FirewallRuleRow
      key={item.rule_id}
      item={item}
      visibleIndex={visibleIndex}
      isMedium={isMedium}
      onRemove={() => handlers.remove(index)}
      onUpdate={patch => handlers.setItem(index, { ...item, ...patch })}
    />
  ));

  return <>
    <div className="fg-page-head">
      <h1 className="fg-page-title">Firewall</h1>
      <Chip tone={!fwEnabled ? "muted" : rules.data.policy === ActionType.ACCEPT ? "ok" : "danger"} label="Status">
        {fwEnabled ? `enabled · ${rules.data.policy}` : "off"}
      </Chip>
      <Chip label="Rules" tooltip="Saved rules, both tables">{rules.data.rules.length}</Chip>
      {valuesChanged
        ? <Chip tone="warn" label="Changes" tooltip="Edits not applied yet">not applied</Chip>
        : null}
      <span className="flex-spacer" />
      <Group gap="xs" wrap="nowrap">
        <Tooltip label={valuesChanged ? "Refresh, dropping the edits not applied" : "Refresh"}>
          <ActionIcon variant="default" size="lg" aria-label="Refresh" loading={rules.isFetching}
            onClick={reload}>
            <TbReload size={16} />
          </ActionIcon>
        </Tooltip>
        <Tooltip label="Firewall settings">
          <ActionIcon variant="default" size="lg" aria-label="Firewall settings" onClick={() => setSettingsModal(true)}>
            <IoSettingsSharp size={16} />
          </ActionIcon>
        </Tooltip>
        <DocsButton doc="firewall" />
        <Button leftSection={<TiTick size={18} />} onClick={applyChanges} disabled={!valuesChanged}>
          Apply changes
        </Button>
      </Group>
    </div>

    <div className="fg-toolbar">
      <Switch checked={fwEnabled} onChange={switchState} label="Enabled" />
      <Group gap="xs" wrap="nowrap">
        <Text size="sm" c="dimmed">Default policy</Text>
        <ActionTypeSelector
          value={currentPolicy}
          onChange={(value) => setCurrentPolicy(value as ActionType)}
        />
      </Group>
      <Group gap="xs" wrap="nowrap">
        <Text size="sm" c="dimmed">Table</Text>
        <SegmentedControl size="xs" value={selectedTab}
          onChange={(v) => setSelectedTab(v as NFTables)}
          data={[{ value: NFTables.FILTER, label: "Filter" }, { value: NFTables.MANGLE, label: "Mangle" }]} />
      </Group>
      <span className="flex-spacer" />
      <Button variant="default" leftSection={<BsPlusLg size={13} />} onClick={emptyRuleAdd}>Add rule</Button>
    </div>
    {items.length > 0 ? <DragDropContext
      onDragEnd={({ destination, source }) => {
        if (!destination || destination.index == source.index) return
        handlers.reorder({
          from: visibleRules[source.index].index,
          to: visibleRules[destination.index].index,
        })
      }}
    >
      <Space h="md" />
      <Droppable droppableId="dnd-list" direction="vertical">
        {(provided) => (
          <Box {...provided.droppableProps} ref={provided.innerRef}>
            {items}
            {provided.placeholder}
          </Box>
        )}
      </Droppable>
    </DragDropContext> : <div className="fg-table-wrap" style={{ padding: "56px 24px", textAlign: "center", marginTop: 16 }}>
      <Title order={3}>No rules in the {selectedTab} table</Title>
      <Text c="dimmed" mt="xs" maw={560} mx="auto">
        Firewall rules are nftables rules managed from here. Add them, order them, then
        enable the firewall — and be careful: a wrong rule can cut off your own access to firegex.
      </Text>
      <Group justify="center" mt="lg">
        <Button leftSection={<BsPlusLg size={13} />} onClick={emptyRuleAdd}>Add rule</Button>
      </Group>
    </div>}

    <YesNoModal
      title='Are you sure to apply the changes to the firewall?'
      description={`If there is a malconfiguration you can lose the access to your server! ⚠️`}
      onClose={() => setEnableFwModal(false)}
      action={enableFirewall}
      opened={enableFwModal}
    />

    <YesNoModal
      title='Are you sure to apply the changes to the firewall?'
      description={`If there is a malconfiguration you can lose the access to your server! ⚠️`}
      onClose={() => setApplyChangeModal(false)}
      action={applyRules}
      opened={applyChangeModal}
    />

    <SettingsModal opened={settingsModal} onClose={() => setSettingsModal(false)} />
  </>
}