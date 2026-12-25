// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

/// The native target has no way to tell that both are one file.
pub fn is_safe_overwrite<I, O>(_input: &I, _output: &O) -> bool {
    true
}
