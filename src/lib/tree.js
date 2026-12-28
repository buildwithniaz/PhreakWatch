// Labelled trees for the packet inspector: which bytes mean what.
// Decoders get `tree` only when somebody wants to look, so normal decoding stays fast.

/** Add a branch and return its list of children, or undefined when no tree is wanted. */
export function branch(tree, name, at, end, value = '') {
  if (!tree) return undefined;
  const node = { name, at, end, value: String(value), kids: [] };
  tree.push(node);
  return node.kids;
}

/** The first branch with this name, however deep it sits. */
export function findBranch(tree, name) {
  for (const node of tree) {
    const found = node.name === name ? node : findBranch(node.kids, name);
    if (found) return found;
  }
  return undefined;
}

/** A tree that was read from a cut-out piece, moved to where the piece sits in the packet. */
export function moveTree(tree, by) {
  for (const node of tree) {
    node.at += by;
    node.end += by;
    moveTree(node.kids, by);
  }
  return tree;
}

/** Print a tree as indented text. */
export function treeText(tree, depth = 0) {
  let out = '';
  for (const node of tree) {
    out += `${'  '.repeat(depth)}${node.name}${node.value ? `: ${node.value}` : ''}\n${treeText(node.kids, depth + 1)}`;
  }
  return out;
}
