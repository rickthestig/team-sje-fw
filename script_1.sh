#!/bin/bash

# --- File Analysis Script ---
# This script analyzes files based on their 'file' type output.
# Requirements: 'file', 'grep', 'noseyparker', 'binwalk', and 'jq' (for parsing JSON output).

# Function to analyze a single file
analyze_file() {
    local file_path="$1"
    
    # Check if the file exists (already checked in main loop, but good practice)
    if [[ ! -f "$file_path" ]]; then
        echo "Error: File not found at $file_path"
        return 1
    fi

    echo "=================================================="
    echo "--- Analyzing $file_path ---"

    # 1. Fetch file type description using the standard 'file' command
    local file_type
    file_type=$(file "$file_path")
    echo "File type: $file_type"

    local base_name
    base_name=$(basename "$file_path")
    
    # 2. Check if type is BINARY (case-insensitive)
    # This covers executables, shared libraries, and often generic data files.
    if echo "$file_type" | grep -qi 'data'; then
        echo "Action: Detected BINARY. Running noseyparker scan for secrets..."
        
        local np_output_file="${base_name}_noseyparker_results.json"
        
        # Run noseyparker by piping the file content (assumes noseyparker accepts stdin)
        # Scan and output results immediately in JSON format to a file.
        # We redirect stderr (2) to /dev/null to suppress common scan warnings.
        # NOTE: noseyparker uses /tmp/np_data for its temporary datastore.
        cat "$file_path" | noseyparker scan --datastore-dir /tmp/np_data --json > "$np_output_file" 2>/dev/null
        
        if [[ $? -eq 0 ]]; then
            echo "Status: Noseyparker scan complete. Raw results saved to $np_output_file"
            echo ""
            
            # 3. Parse JSON output to find insecure items (findings/secrets)
            if command -v jq &> /dev/null; then
                echo "--- Insecure Items Found (Parsed Findings via jq) ---"
                
                # Extract the description of the finding and the relevant lines of code/text
                jq -r '.findings[] | 
                       "Finding: " + .description, 
                       (.locations[].snippet.lines[] | "  - Line \(.lineno): \(.text | rtrimstr("\n"))")' \
                    "$np_output_file" | less
                
                echo "--------------------------------------------------------"
            else
                echo "Warning: 'jq' not found. Cannot automatically parse JSON results. Check $np_output_file manually."
            fi
        else
            echo "Error running noseyparker. Check installation and permissions. Skipping noseyparker analysis."
        fi

    # 4. Check if type is 'Linux' (case-insensitive)
    # This often indicates a Linux kernel image, compressed filesystem, or firmware data.
    elif echo "$file_type" | grep -qi 'Executable'; then
        echo "Action: Detected LINUX-related file (e.g., firmware/kernel). Running binwalk extraction..."

        local extract_dir="${base_name}_binwalk_extracted"
        
        # Run binwalk extraction
        # -e: extract files automatically
        # -C: set custom output directory
        binwalk -e --preserve-symlinks "$file_path" -C "$extract_dir"

        if [[ $? -eq 0 ]]; then
            echo "Status: Binwalk extraction complete. Files extracted to $extract_dir"
            
            # 5. Search extracted contents for BusyBox version and other insecure items
            echo "--- Searching Extracted Content ---"
            
            # Search for BusyBox version string
            echo "-> BusyBox version search:"
            grep -rwi 'busybox version' "$extract_dir" | awk -F: '{print "  " $1 ": " $2}' || echo "  (BusyBox version not explicitly found)"
            
            # Search for common insecure items (e.g., hardcoded credentials, debug strings)
            echo ""
            echo "-> Common Insecure Item search (passwords, keys, debug):"
            grep -rwiE 'passw|secret|key|debug|todo|fixme' "$extract_dir" | awk -F: '{print "  " $1 ": " $2}' || echo "  (None of the searched insecure items found)"
            echo "-----------------------------------"
        else
            echo "Error running binwalk. Check installation and ensure the file is a valid firmware/archive. Skipping binwalk analysis."
        fi
    
    else
        echo "Skipped: File type not recognized for specific analysis ('binary' or 'Linux' related)."
    fi

    echo "=================================================="
    echo ""
}

# --- Main Execution ---

echo "Starting analysis of all regular files in the current directory..."

# Loop through all items in the current directory
for file_arg in *; do
    # Check if the item is a regular file before analyzing
    if [[ -f "$file_arg" ]]; then
        analyze_file "$file_arg"
    else
        echo "Skipped: $file_arg is not a regular file."
    fi
done

echo "Script execution finished for all analyzed files."
