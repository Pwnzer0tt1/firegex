import { NumberInput, NumberInputProps, TextInput, TextInputProps } from "@mantine/core"
import { forwardRef, InputEventHandler, useState } from "react"
import { regex_port, regex_range_port } from "../js/utils"

/** Undoes the keystroke that would leave the field holding something `pattern` does not match. */
const useOnly = (
    pattern: string, initial: unknown, onInput?: InputEventHandler<HTMLInputElement>,
): InputEventHandler<HTMLInputElement> => {
    const [last, setLast] = useState(initial?.toString() ?? "")
    return e => {
        const target = e.currentTarget
        if (target.value.match(pattern)) setLast(target.value)
        else target.value = last
        onInput?.(e)
    }
}

const PortInput = forwardRef<HTMLInputElement, NumberInputProps>(({ onInput, style, ...props }, ref) => <NumberInput
    variant="filled"
    hideControls
    placeholder="80"
    min={1}
    max={65535}
    style={{ width: "75px", ...style }}
    {...props}
    onInput={useOnly(regex_port, props.value ?? props.defaultValue, onInput)}
    ref={ref}
/>)

export const PortRangeInput = forwardRef<HTMLInputElement, TextInputProps>(({ onInput, style, ...props }, ref) => <TextInput
    variant="filled"
    placeholder="1000-1337"
    style={{ width: "150px", ...style }}
    {...props}
    onInput={useOnly(regex_range_port, props.value ?? props.defaultValue, onInput)}
    ref={ref}
/>)

export default PortInput
