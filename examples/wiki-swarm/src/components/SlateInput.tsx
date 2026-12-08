import React from "react";
import { createEditor, Descendant, Transforms } from 'slate';
import {
  Slate,
  Editable,
  withReact,
  ReactEditor,
  type RenderElementProps,
  type RenderLeafProps,
} from 'slate-react';
import { withHistory } from 'slate-history';
import { Element, Leaf, onHotkeyDown, Toolbar } from './Slate';

export function SlateInput({placeholder, disabled, value, onChange}: {
    placeholder?: string;
    disabled?: boolean;
    value: Descendant[];
    onChange: (description: Descendant[]) => void;
}) {
    const editor = React.useMemo(() => withHistory(withReact(createEditor())), []);
    const renderElement = React.useCallback((props: RenderElementProps) => <Element {...props} />, []);
    const renderLeaf = React.useCallback((props: RenderLeafProps) => <Leaf {...props} />, []);
    const serializedValue = React.useMemo(() => JSON.stringify(value), [value]);

    React.useEffect(() => {
        if (JSON.stringify(editor.children) === serializedValue) return;
        if (ReactEditor.isFocused(editor)) return;
        Transforms.deselect(editor);
        editor.children = value;
        editor.onChange();
    }, [editor, serializedValue, value]);

    return (
        <Slate
            editor={editor}
            initialValue={value}
            onChange={(next) => {
                if (editor.operations.some((operation) => operation.type !== 'set_selection'))
                    onChange(next);
            }}
        >
            <Toolbar className="mb-1" />
            <Editable
                className="form-control"
                style={{
                    minHeight: "100px",
                }}
                renderElement={renderElement}
                renderLeaf={renderLeaf}
                placeholder={placeholder}
                onKeyDown={onHotkeyDown(editor)}
                spellCheck
                readOnly={disabled}
            />
        </Slate>
    );
}
