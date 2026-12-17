// Wait for the DOM content to be fully loaded
document.addEventListener('DOMContentLoaded', function () {
    // Get the ul element containing running tasks
    const ulElement = document.getElementById('running-tasks-dropdown');
    // Count the number of tasks
    const numTasks = ulElement.getElementsByTagName('li').length;
    // Update the task counter display
    document.getElementById('task-counter').textContent = numTasks;

    // Hide the ulElement if it contains no li elements
    if (numTasks.length === 0) {
        ulElement.style.display = "none";
    }
});

// Retrieve pending tasks from localStorage or initialize an empty object
var keys = JSON.parse(window.localStorage.getItem("pendingTasks"))
if (!keys) {
    keys = {};
}

// Get the container for displaying running tasks
const working_tasks = document.getElementById("running-tasks-dropdown");

// Set the interval for polling server for task status
var pollInterval = 10000; //ms

// Iterate over pending tasks and display them
let taskNumber = 1; // Initialize a counter for task numbers
for (const [key, task_name] of Object.entries(keys)) {
    let new_task_name = document.createElement("li");
    // Append task number to the task name
    new_task_name.textContent = `${taskNumber}. ${task_name}`;
    new_task_name.id = key;
    working_tasks.appendChild(new_task_name);
    taskNumber++;

    // Start polling status for each task
    new Promise(resolve => pollStatus(key, resolve));
}

// Function to poll task status from the server
async function pollStatus(key, resolve) {
    // Fetch status update from server
    update = await fetch(`/status/${key}`, {
        method: "GET",
    });

    // Adjust the polling interval (example formula)
    pollInterval = 2.718281828 * (pollInterval ** 0.5772156649);
    
    // If task is completed
    if (update.status == 201) {
        // Get all processing tasks
        keys = JSON.parse(window.localStorage.getItem("pendingTasks"));
        
        // Mark completed task visually
        let completed_task = document.getElementById(`process-${key}`);
        if (completed_task) {
            completed_task.className += " completed";
        }
        


        // Add process counter circle
        const ulElement = document.getElementById('running-tasks-dropdown');
        const numTasks = ulElement.getElementsByTagName('li').length;
        document.getElementById('task-counter').textContent = numTasks;
        
        // Update task in uploaded files table
        let new_folder = JSON.parse(await update.text());
        if (typeof window.updateCompletedTaskInTable === "function") {
            updateCompletedTaskInTable(key, new_folder);
        }
        

        // alert
        const leadCount = Number(new_folder.review_leads);
        const reviewNotice = Number.isSafeInteger(leadCount) && leadCount > 0
            ? ` <a href="/explore/${encodeURIComponent(new_folder.new)}#explorer-review">${leadCount}${new_folder.review_leads_limited ? "+" : ""} potential flow ${leadCount === 1 ? "lead" : "leads"}</a>`
            : "";
        const preview = new_folder.review_preview;
        const linkToPoint = (point, label) => point && [point.scope_id, point.index, point.line]
            .every(value => Number.isSafeInteger(value) && value >= 0)
            ? ` <a href="/view_graph/${encodeURIComponent(new_folder.new)}/${point.scope_id}/source/instruction/${point.index}">${label} line ${point.line}</a>`
            : "";
        const endpoints = preview ? linkToPoint(preview.origin, "Source") + linkToPoint(preview.sink, "Sink") : "";
        const reviewed = Number(new_folder.ai_reviewed);
        const reviewStatus = Number.isSafeInteger(reviewed) && reviewed > 0 ? ` · AI reviewed ${reviewed} flow ${reviewed === 1 ? "lead" : "leads"}` : "";
        const inputCount = Number(new_folder.review_inputs);
        const inputNotice = Number.isSafeInteger(inputCount) && inputCount > 0
            ? ` <a href="/explore/${encodeURIComponent(new_folder.new)}/inputs">${inputCount} input ${inputCount === 1 ? "marker" : "markers"}</a>`
            : "";
        const inputReviewed = Number(new_folder.ai_inputs_reviewed);
        const inputFlags = Number(new_folder.ai_inputs_flagged);
        const inputReview = Number.isSafeInteger(inputReviewed) && inputReviewed > 0
            ? ` · AI reviewed ${inputReviewed} of ${inputCount} inputs` : "";
        const flagged = Number.isSafeInteger(inputFlags) && inputFlags > 0
            ? ` · <a href="/explore/${encodeURIComponent(new_folder.new)}/inputs?focus=flagged">${inputFlags} flagged for review</a>` : "";
        flash_alert(`<b>• ${escapeAlertText(keys[key])} completed!</b>${inputNotice}${inputReview}${flagged}${reviewNotice}${reviewStatus}${endpoints}`, "completed", false);

        // location.reload();
        // Update local storage
        delete keys[key]
        window.localStorage.setItem("pendingTasks", JSON.stringify(keys));
        // Resolve with the response text
        resolve(new_folder);

    }
    else if ([403, 404, 410].includes(update.status)) {
        // Get all processing tasks
        keys = JSON.parse(window.localStorage.getItem("pendingTasks"));
        
        // Mark completed task visually
        let failed_task = document.getElementById(`process-${key}`);
        if (failed_task) {
            failed_task.className += " failed";
        }
        

        // Add process counter circle
        const ulElement = document.getElementById('running-tasks-dropdown');
        const numTasks = ulElement.getElementsByTagName('li').length;
        document.getElementById('task-counter').textContent = numTasks;
        
        // Remove process from uploaded files table 
        if (typeof window.updateCompletedTaskInTable === "function") {
            updateCompletedTaskInTable(key, undefined);
        }

        // alert
        let error_msg = update.status === 403 ? "Session access expired" : (await update.json()).message;
        flash_alert(`${escapeAlertText(keys[key])} failed<br>Error: ${escapeAlertText(error_msg)}`, "failed", false);

        // location.reload();
        
        // Update local storage
        delete keys[key]
        window.localStorage.setItem("pendingTasks", JSON.stringify(keys));
        // Resolve with the response text
        resolve(error_msg);
    }
    else {
        // Continue polling
        setTimeout(() => pollStatus(key, resolve), pollInterval);
    };
}

// Define a global variable for the root URL
const $SCRIPT_ROOT = (window.location.port)? 
            `${window.location.protocol}//${window.location.hostname}:${window.location.port}`
            : `${window.location.protocol}//${window.location.hostname}`

function requestToken() {
    return document.querySelector('meta[name="codevisor-request-token"]')?.content || "";
}

function escapeAlertText(value) {
    const span = document.createElement("span");
    span.textContent = value;
    return span.innerHTML;
}

// Function to display flash alerts
function flash_alert(message, category, clean) {
    if (typeof (clean) === "undefined") clean = true;
    if (clean) {
        remove_alerts();
    }
    var htmlString = 
        `<div class="alert ${category}" id="alert${taskNumber}">\
            <div class="alert-header">\
                <strong>Task Progress</strong>\
                <small>: Just Now</small>\
                    <span class="close" aria-hidden="true" onclick="remove_alerts(${taskNumber})">×</span>\
            </div>\
            <div class="alert-body">${message}</div>\
        </div>`;
    taskNumber++;
    let alert_list = document.getElementById("alerts");
    alert_list.innerHTML = htmlString + alert_list.innerHTML;
    alert_list.style.display = "block";
}

// Function to remove alerts
function remove_alerts(alertNumber) {
    if (!alertNumber) {
        let alert_list = document.getElementById("alerts");
        alert_list.innerHTML = "";
        return;
    }
    let alert_remove = document.getElementById(`alert${alertNumber}`);
    console.log(alert_remove);
    alert_remove.remove();
    return;
}

// Function to asynchronously post data
async function async_post(link, upload_id) {
    const fileField = document.getElementById(upload_id || "file");
    const selectedFile = fileField?.files[0];
    if (!selectedFile) {
        flash_alert("Choose a PHP or ZIP file to upload.", "failed");
        return;
    }
    const upload = new FormData();
    upload.append("file", selectedFile);
    const reviewProvider = fileField.form?.querySelector('[name="review_provider"]')?.value;
    if (reviewProvider) upload.append("review_provider", reviewProvider);
    let response;
    try {
        response = await fetch(link ? `/${link}` : "/upload", {
            method: "POST",
            headers: {"X-Codevisor-Request-Token": requestToken()},
            body: upload,
        });
    } catch {
        flash_alert("Could not reach Code Visualizer.", "failed");
        return;
    }
    if (response.status === 202) {
        // Extract the key from the response
        let key = await response.text();

        // Update pending tasks and local storage
        keys[key] = selectedFile.name;
        window.localStorage.setItem("pendingTasks", JSON.stringify(keys));
        // Add the task to the list
        let new_task_name = document.createElement("li")
        new_task_name.textContent = `${taskNumber}. ${keys[key]}`; // Append task number to the task name
        new_task_name.id = `process-${key}`;
        working_tasks.appendChild(new_task_name);

        // Add process counter circle
        const ulElement = document.getElementById('running-tasks-dropdown');
        const numTasks = ulElement.getElementsByTagName('li').length;
        document.getElementById('task-counter').textContent = numTasks;
        // location.reload();
        addPendingTasksToTable(key);

        // If upload successful, start polling task status
        // processing
        new Promise(resolve => pollStatus(key, resolve));
        document.getElementById("myModal").style.display = "none";
    }
    else if ([422, 503, 507].includes(response.status) && response.headers.get("content-type")?.includes("application/json")) {
        const { message } = await response.json();
        flash_alert(escapeAlertText(message), "failed");
    }
    else {
        const message = response.status === 403 ? "Reload this page before uploading." : "File upload failed.";
        flash_alert(message, "failed");
    }

    // Await the resolution of the polling promise

}
