use clap::{Args, Parser, Subcommand};
use pyclone_rs::backends::{list_backends, open_remote};
use pyclone_rs::config::ConfigManager;
use pyclone_rs::filters::{parse_size, FilterConfig};
use pyclone_rs::models::{format_bytes, TransferStats};
use pyclone_rs::operations::{
    check, copy, delete_path, list_entries, move_objects, render_tree, size_summary, sync,
    TransferOptions,
};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "pyclone",
    version,
    about = "High-performance Rust cloud storage sync and management CLI inspired by rclone."
)]
struct Cli {
    /// Path to pyclone.conf
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Verbose transfer output
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Default, Clone)]
struct FilterArgs {
    /// Include files matching glob pattern (repeatable)
    #[arg(long)]
    include: Vec<String>,
    /// Exclude files matching glob pattern (repeatable)
    #[arg(long)]
    exclude: Vec<String>,
    /// Minimum file size (e.g. 10K, 5M)
    #[arg(long)]
    min_size: Option<String>,
    /// Maximum file size (e.g. 100M, 1G)
    #[arg(long)]
    max_size: Option<String>,
}

impl FilterArgs {
    fn build(&self) -> Result<FilterConfig, String> {
        let min_size = match &self.min_size {
            Some(s) => Some(parse_size(s).map_err(|e| e.to_string())?),
            None => None,
        };
        let max_size = match &self.max_size {
            Some(s) => Some(parse_size(s).map_err(|e| e.to_string())?),
            None => None,
        };
        FilterConfig::new(&self.include, &self.exclude, min_size, max_size)
            .map_err(|e| e.to_string())
    }
}

#[derive(Args, Clone)]
struct TransferArgs {
    #[command(flatten)]
    filters: FilterArgs,
    /// Show actions without making changes
    #[arg(long)]
    dry_run: bool,
    /// Compare by MD5/ETag checksum
    #[arg(long)]
    checksum: bool,
    /// Compare by file size only
    #[arg(long)]
    size_only: bool,
    /// Number of concurrent file transfers
    #[arg(long, default_value_t = 4)]
    transfers: usize,
    /// Bandwidth limit per second (e.g. 500K, 10M)
    #[arg(long)]
    bwlimit: Option<String>,
}

impl TransferArgs {
    fn build(&self, verbose: bool) -> Result<TransferOptions, String> {
        let bwlimit = match &self.bwlimit {
            Some(s) => Some(parse_size(s).map_err(|e| e.to_string())?),
            None => None,
        };
        Ok(TransferOptions {
            dry_run: self.dry_run,
            checksum: self.checksum,
            size_only: self.size_only,
            transfers: self.transfers,
            bwlimit,
            filters: self.filters.build()?,
            verbose,
        })
    }
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print configured remotes
    Show {
        #[arg(long)]
        show_secrets: bool,
    },
    /// List configured remote names
    Listremotes,
    /// Create or update a remote
    Create {
        name: String,
        #[arg(value_name = "TYPE")]
        backend_type: String,
        #[arg(value_name = "KEY=VALUE")]
        params: Vec<String>,
    },
    /// Delete a configured remote
    Delete { name: String },
}

#[derive(Subcommand)]
enum Commands {
    /// Show pyclone version
    Version,
    /// List available storage backends and options
    Backends { name: Option<String> },
    /// Manage remote configurations
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// List objects with size and path
    Ls {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
    },
    /// List objects with size, modification time, and path
    Lsl {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
    },
    /// List top-level directories and files
    Lsd {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
    },
    /// Display contents as a tree
    Tree {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
    },
    /// Copy files from source to destination, skipping identical files
    Copy {
        source: String,
        dest: String,
        #[command(flatten)]
        transfer: TransferArgs,
    },
    /// Make destination identical to source (deletes extra files in destination)
    Sync {
        source: String,
        dest: String,
        #[command(flatten)]
        transfer: TransferArgs,
    },
    /// Move files from source to destination
    Move {
        source: String,
        dest: String,
        #[command(flatten)]
        transfer: TransferArgs,
    },
    /// Check if files in source and destination match
    Check {
        source: String,
        dest: String,
        #[command(flatten)]
        transfer: TransferArgs,
    },
    /// Delete matching objects at target
    Delete {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
        #[arg(long)]
        dry_run: bool,
    },
    /// Create a directory/prefix
    Mkdir { target: String },
    /// Stream a file to stdout
    Cat { target: String },
    /// Show total object count and size
    Size {
        target: String,
        #[command(flatten)]
        filters: FilterArgs,
    },
}

fn print_stats(label: &str, stats: &TransferStats) {
    println!(
        "{}: copied={}, skipped={}, deleted={}, errors={}, transferred={} in {:.2}s ({}/s)",
        label,
        stats.copied,
        stats.skipped,
        stats.deleted,
        stats.errors,
        format_bytes(stats.bytes_transferred as f64),
        stats.elapsed_seconds,
        format_bytes(stats.speed_bps()),
    );
}

fn run(cli: Cli) -> Result<u8, String> {
    let cm = ConfigManager::new(cli.config.as_deref());

    match cli.command {
        Commands::Version => {
            println!("pyclone {} (rust)", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Commands::Backends { name } => {
            let all = list_backends();
            if let Some(n) = name {
                let lower = n.to_ascii_lowercase();
                if let Some(desc) = all.iter().find(|b| b.name == lower) {
                    println!("{}: {}", desc.name, desc.description);
                    if desc.schema.is_empty() {
                        println!("Options: (none)");
                    } else {
                        println!("Options:");
                        for (k, d) in desc.schema {
                            println!("  {:<22} {}", k, d);
                        }
                    }
                    Ok(0)
                } else {
                    eprintln!("Unknown backend: {}", n);
                    Ok(1)
                }
            } else {
                for b in all {
                    println!("{:<12} {}", b.name, b.description);
                }
                Ok(0)
            }
        }
        Commands::Config { cmd } => match cmd {
            ConfigCmd::Show { show_secrets } => {
                let text = cm.dump(!show_secrets).map_err(|e| e.to_string())?;
                if text.is_empty() {
                    println!("(No remotes configured in {})", cm.path.display());
                } else {
                    println!("{}", text);
                }
                Ok(0)
            }
            ConfigCmd::Listremotes => {
                for r in cm.list_remotes().map_err(|e| e.to_string())? {
                    println!("{}:", r);
                }
                Ok(0)
            }
            ConfigCmd::Create {
                name,
                backend_type,
                params,
            } => {
                let btype = backend_type.to_ascii_lowercase();
                if !list_backends().iter().any(|b| b.name == btype) {
                    eprintln!("Unknown backend type: {}", backend_type);
                    return Ok(2);
                }
                let mut opts = BTreeMap::new();
                for item in params {
                    let Some((k, v)) = item.split_once('=') else {
                        eprintln!("Invalid parameter {:?}; expected KEY=VALUE", item);
                        return Ok(2);
                    };
                    opts.insert(k.trim().to_string(), v.trim().to_string());
                }
                cm.set_remote(&name, &btype, &opts)
                    .map_err(|e| e.to_string())?;
                println!(
                    "Saved remote '{}' ({}) to {}",
                    name,
                    btype,
                    cm.path.display()
                );
                Ok(0)
            }
            ConfigCmd::Delete { name } => {
                if cm.delete_remote(&name).map_err(|e| e.to_string())? {
                    println!("Deleted remote '{}'", name);
                    Ok(0)
                } else {
                    eprintln!("Remote '{}' not found", name);
                    Ok(1)
                }
            }
        },
        Commands::Ls { target, filters } => {
            let flt = filters.build()?;
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            for obj in list_entries(&*backend, &prefix, true, &flt).map_err(|e| e.to_string())? {
                if !obj.is_dir {
                    println!("{:>10} {}", obj.size, obj.path);
                }
            }
            Ok(0)
        }
        Commands::Lsl { target, filters } => {
            let flt = filters.build()?;
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            for obj in list_entries(&*backend, &prefix, true, &flt).map_err(|e| e.to_string())? {
                if !obj.is_dir {
                    println!("{:>10} {} {}", obj.size, obj.mtime_iso(), obj.path);
                }
            }
            Ok(0)
        }
        Commands::Lsd { target, filters } => {
            let flt = filters.build()?;
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            for obj in list_entries(&*backend, &prefix, false, &flt).map_err(|e| e.to_string())? {
                let kind = if obj.is_dir { "DIR " } else { "FILE" };
                println!("{} {:>10} {}", kind, obj.size, obj.path);
            }
            Ok(0)
        }
        Commands::Tree { target, filters } => {
            let flt = filters.build()?;
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            println!(
                "{}",
                render_tree(&*backend, &prefix, &flt).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Copy {
            source,
            dest,
            transfer,
        } => {
            let opts = transfer.build(cli.verbose)?;
            let (sb, sp) = open_remote(&source, &cm).map_err(|e| e.to_string())?;
            let (db, dp) = open_remote(&dest, &cm).map_err(|e| e.to_string())?;
            let stats = copy(&*sb, &sp, &*db, &dp, &opts).map_err(|e| e.to_string())?;
            print_stats("COPY", &stats);
            Ok(if stats.errors == 0 { 0 } else { 1 })
        }
        Commands::Sync {
            source,
            dest,
            transfer,
        } => {
            let opts = transfer.build(cli.verbose)?;
            let (sb, sp) = open_remote(&source, &cm).map_err(|e| e.to_string())?;
            let (db, dp) = open_remote(&dest, &cm).map_err(|e| e.to_string())?;
            let stats = sync(&*sb, &sp, &*db, &dp, &opts).map_err(|e| e.to_string())?;
            print_stats("SYNC", &stats);
            Ok(if stats.errors == 0 { 0 } else { 1 })
        }
        Commands::Move {
            source,
            dest,
            transfer,
        } => {
            let opts = transfer.build(cli.verbose)?;
            let (sb, sp) = open_remote(&source, &cm).map_err(|e| e.to_string())?;
            let (db, dp) = open_remote(&dest, &cm).map_err(|e| e.to_string())?;
            let stats = move_objects(&*sb, &sp, &*db, &dp, &opts).map_err(|e| e.to_string())?;
            print_stats("MOVE", &stats);
            Ok(if stats.errors == 0 { 0 } else { 1 })
        }
        Commands::Check {
            source,
            dest,
            transfer,
        } => {
            let opts = transfer.build(cli.verbose)?;
            let (sb, sp) = open_remote(&source, &cm).map_err(|e| e.to_string())?;
            let (db, dp) = open_remote(&dest, &cm).map_err(|e| e.to_string())?;
            let res = check(&*sb, &sp, &*db, &dp, &opts).map_err(|e| e.to_string())?;
            for p in &res.missing_in_dst {
                println!("MISSING IN DST: {}", p);
            }
            for p in &res.missing_in_src {
                println!("MISSING IN SRC: {}", p);
            }
            for p in &res.differ {
                println!("DIFFER:         {}", p);
            }
            println!(
                "CHECK: matched={}, differ={}, missing_in_dst={}, missing_in_src={}",
                res.matched.len(),
                res.differ.len(),
                res.missing_in_dst.len(),
                res.missing_in_src.len()
            );
            Ok(if res.ok() { 0 } else { 1 })
        }
        Commands::Delete {
            target,
            filters,
            dry_run,
        } => {
            let opts = TransferOptions {
                dry_run,
                filters: filters.build()?,
                verbose: cli.verbose,
                ..Default::default()
            };
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            let stats = delete_path(&*backend, &prefix, &opts).map_err(|e| e.to_string())?;
            print_stats("DELETE", &stats);
            Ok(if stats.errors == 0 { 0 } else { 1 })
        }
        Commands::Mkdir { target } => {
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            backend.mkdir(&prefix).map_err(|e| e.to_string())?;
            Ok(0)
        }
        Commands::Cat { target } => {
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            let mut reader = backend.open_read(&prefix).map_err(|e| e.to_string())?;
            let mut stdout = io::stdout().lock();
            io::copy(&mut reader, &mut stdout).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
            Ok(0)
        }
        Commands::Size { target, filters } => {
            let flt = filters.build()?;
            let (backend, prefix) = open_remote(&target, &cm).map_err(|e| e.to_string())?;
            let (count, total) =
                size_summary(&*backend, &prefix, &flt).map_err(|e| e.to_string())?;
            println!("Total objects: {}", count);
            println!(
                "Total size:    {} ({} Bytes)",
                format_bytes(total as f64),
                total
            );
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("Error: {}", msg);
            ExitCode::from(1)
        }
    }
}
