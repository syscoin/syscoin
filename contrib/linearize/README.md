# Linearize
Construct a linear, no-fork, best version of the Syscoin blockchain.

## Step 1: Download hash list

    $ ./linearize-hashes.py linearize.cfg > hashlist.txt

Required configuration file settings for linearize-hashes:
* RPC: `datadir` (Required if `rpcuser` and `rpcpassword` are not specified)
* RPC: `rpcuser`, `rpcpassword` (Required if `datadir` is not specified)

Optional config file setting for linearize-hashes:
* RPC: `host`  (Default: `127.0.0.1`)
* RPC: `port`  (Default: `8370`)
* Blockchain: `min_height`, `max_height`
* `rev_hash_bytes`: If true, the written block hash list will be
byte-reversed. (In other words, the hash returned by getblockhash will have its
bytes reversed.) False by default. Intended for generation of
standalone hash lists but safe to use with linearize-data.py, which will output
the same data no matter which byte format is chosen.

The `linearize-hashes` script requires a connection, local or remote, to a
JSON-RPC server. Running `syscoind` or `syscoin-qt -server` will be sufficient.

The script matches each batch response to its request by JSON-RPC ID and
writes one hash per line in ascending height order, regardless of response
order. Byte reversal applies to each hash individually.
Hashes are normalized to lowercase so they match the case-sensitive hash
keys used by `linearize-data.py`.

Each batch must contain exactly one successful response per requested ID,
with a 64-character hexadecimal block hash. Missing, duplicate or invalid
responses cause the script to report an error on stderr and exit with a
nonzero status before writing any hashes from that batch. Lookup errors
identify the requested block height. Earlier complete batches may already
have been written, so discard the hash list if the script fails.

## Step 2: Copy local block data

    $ ./linearize-data.py linearize.cfg

Use the same network for both steps. The default magic and genesis are for
Syscoin mainnet. For Tanenbaum, select the testnet RPC port, magic, genesis
and blocks directory together in `example-linearize.cfg`. Start the list at
height zero. A pruned node must still have every requested block on disk.

The RPC calls that produce the list can span a reorganization. The copier
checks that each selected block follows the preceding hash before publishing
the export. If it reports a parent mismatch, regenerate the whole hash list
and retry with a matching snapshot. A connected list can still describe an
older branch. Confirm the final hash against the intended tip.

The copier stages all output on the destination filesystem. Missing or
short records fail the command without publishing a partial export. A
successful single-file export replaces `output_file` atomically. For split
output use a separate empty directory. Each file is renamed separately
once copying completes. Check the exit status before distributing any files.
The copier checks the header hash and walks each selected block's disk
serialization, including AuxPoW, transaction witnesses and the NEVM trailer.
The serialized length must match the record prefix exactly, even when zero
padding or another block follows it. Core validates the blocks on import.

### Repaired NEVM payloads

Copy from a stopped node or a consistent, read-only snapshot. Core can
append a corrected NEVM payload without changing the block hash. An
interrupted repair can also leave a later record that the block index
never selected. The copier therefore scans all the block files even when
exporting a prefix. Core pads block file numbers to at least five digits,
so the scan continues from `blk99999.dat` to `blk100000.dat`. It ignores
identical duplicates and stops before publication if two requested
records with the same hash differ.

To resolve a conflict, use the fully validated, repaired node for this
snapshot. Export the indexed raw block for the reported hash into a fresh
directory. Use the correct network and data directory for your node.

    mkdir -p indexed
    syscoin-cli getblock "$hash" 0 > "indexed/$hash.hex"

Set `indexed_blocks=indexed` in the copy configuration and retry on the
matching snapshot. Use the ordinary lowercase RPC hash in the filename,
even with `rev_hash_bytes`. A file selects only a byte-for-byte matching
local block without its eight-byte disk prefix. An absent match stops
the export. Do not reuse files from a different snapshot or choose a
record based on its position.

Required configuration file settings:
* `output_file`: The file that will contain the final blockchain.
      or
* `output`: Output directory for linearized `blocks/blkNNNNN.dat` output.

Optional config file setting for linearize-data:
* `debug_output`: Some printouts may not always be desired. If true, such output
will be printed.
* `file_timestamp`: Set each file's last-accessed and last-modified times,
respectively, to the current time and to the timestamp of the most recent block
written to the script's blockchain.
* `genesis`: The hash of the genesis block in the blockchain.
* `input`: syscoind blocks/ directory containing blkNNNNN.dat
* `hashlist`: text file containing list of block hashes created by
linearize-hashes.py.
* `max_out_sz`: Target size for files created by the `output` directory option.
(Default: `1000*1000*1000 bytes`)
* `netmagic`: Network magic number.
* `out_of_order_cache_sz`: If out-of-order blocks are being read, the block can
be written to a cache so that the blockchain doesn't have to be sought again.
This option specifies the cache size. (Default: `100*1000*1000 bytes`)
* `rev_hash_bytes`: If true, the block hash list written by linearize-hashes.py
will be byte-reversed when read by linearize-data.py. See the linearize-hashes
entry for more information.
* `split_timestamp`: In directory mode, split blockchain files when a new month is first seen, in
addition to reaching a maximum file size (`max_out_sz`).
