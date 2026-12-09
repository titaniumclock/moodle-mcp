use std::sync::Mutex;

use serde::Serialize;
use serde_json::{Value, json};

use crate::html::{DEFAULT_FIELD_MAX_BYTES, DEFAULT_RESPONSE_MAX_BYTES, sanitize_html, truncate_utf8};
use crate::moodle::{MoodleBackend, MoodleError, SiteInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolAvailability {
    LocalWithDownloads,
    RemoteReadOnly,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

pub struct MoodleTools<B>
where
    B: MoodleBackend,
{
    backend: B,
    availability: ToolAvailability,
    site_info_cache: Mutex<Option<SiteInfo>>,
}

impl<B> MoodleTools<B>
where
    B: MoodleBackend,
{
    pub fn new(backend: B, availability: ToolAvailability) -> Self {
        Self {
            backend,
            availability,
            site_info_cache: Mutex::new(None),
        }
    }

    pub fn list_tools(&self, include_annotations: bool) -> Vec<ToolDefinition> {
        let mut defs = vec![
            tool_def(
                "moodle_get_site_info",
                "Get authenticated Moodle user and site metadata, including allowed web service functions.",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_list_courses",
                "List courses enrolled by the authenticated user. Optionally filter by status (inprogress, past, future, all).",
                json!({
                    "type": "object",
                    "properties": {
                        "status": {
                            "type": "string",
                            "enum": ["inprogress", "past", "future", "all"],
                            "description": "Filter courses by timeline status. Defaults to 'all'."
                        }
                    },
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_get_course_contents",
                "Get sections, modules, and downloadable file links for a course.",
                json!({
                    "type": "object",
                    "properties": {
                        "course_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle course ID."
                        },
                        "section_number": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Optional section number filter to limit response size."
                        },
                        "include_descriptions": {
                            "type": "boolean",
                            "description": "Whether to include sanitized HTML descriptions and summaries. Defaults to true."
                        }
                    },
                    "required": ["course_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_get_course_pages",
                "Read inline Moodle Page modules (syllabi, lab instructions) for a course as sanitized plain text.",
                json!({
                    "type": "object",
                    "properties": {
                        "course_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle course ID."
                        }
                    },
                    "required": ["course_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_list_assignments",
                "List Moodle assignments (definitions, due dates, instructions) for a specific course or active courses.",
                json!({
                    "type": "object",
                    "properties": {
                        "course_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional Moodle course ID. If omitted, queries enrolled in-progress courses."
                        }
                    },
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_get_assignment_status",
                "Check the authenticated user's submission status (submitted, draft, grading, feedback) for a single assignment.",
                json!({
                    "type": "object",
                    "properties": {
                        "assignment_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle assignment ID from moodle_list_assignments."
                        }
                    },
                    "required": ["assignment_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_list_upcoming_events",
                "List upcoming calendar events and deadlines from Moodle.",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_list_forums",
                "List forums (announcements, Q&A) in a specific Moodle course.",
                json!({
                    "type": "object",
                    "properties": {
                        "course_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle course ID."
                        }
                    },
                    "required": ["course_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_list_forum_discussions",
                "List discussion threads in a Moodle forum.",
                json!({
                    "type": "object",
                    "properties": {
                        "forum_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle forum ID."
                        },
                        "page": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Zero-based page index. Defaults to 0."
                        },
                        "per_page": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 50,
                            "description": "Discussions per page (1-50). Defaults to 20."
                        }
                    },
                    "required": ["forum_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
            tool_def(
                "moodle_get_forum_discussion_posts",
                "Read all posts and replies inside a Moodle forum discussion thread.",
                json!({
                    "type": "object",
                    "properties": {
                        "discussion_id": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Numeric Moodle discussion ID from moodle_list_forum_discussions."
                        }
                    },
                    "required": ["discussion_id"],
                    "additionalProperties": false
                }),
                true,
                include_annotations,
            ),
        ];

        if self.availability == ToolAvailability::LocalWithDownloads {
            defs.push(tool_def(
                "moodle_download_resource",
                "Download a same-origin Moodle course file into the configured local download directory without overwriting existing files.",
                json!({
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "Same-origin Moodle file URL (pluginfile.php or webservice/pluginfile.php)."
                        },
                        "filename": {
                            "type": "string",
                            "description": "Optional single filename (no directory separators) to avoid collisions when overwrite is disabled."
                        }
                    },
                    "required": ["url"],
                    "additionalProperties": false
                }),
                false,
                include_annotations,
            ));
        }

        defs
    }

    pub async fn call_tool(&self, name: &str, args: &Value) -> Result<String, MoodleError> {
        let output = match name {
            "moodle_get_site_info" => self.handle_get_site_info().await?,
            "moodle_list_courses" => self.handle_list_courses(args).await?,
            "moodle_get_course_contents" => self.handle_get_course_contents(args).await?,
            "moodle_get_course_pages" => self.handle_get_course_pages(args).await?,
            "moodle_list_assignments" => self.handle_list_assignments(args).await?,
            "moodle_get_assignment_status" => self.handle_get_assignment_status(args).await?,
            "moodle_list_upcoming_events" => self.handle_list_upcoming_events().await?,
            "moodle_list_forums" => self.handle_list_forums(args).await?,
            "moodle_list_forum_discussions" => self.handle_list_forum_discussions(args).await?,
            "moodle_get_forum_discussion_posts" => {
                self.handle_get_forum_discussion_posts(args).await?
            }
            "moodle_download_resource" => self.handle_download_resource(args).await?,
            _ => {
                return Err(MoodleError::InvalidArguments(format!(
                    "unknown tool '{name}'"
                )));
            }
        };

        Ok(truncate_utf8(&output, DEFAULT_RESPONSE_MAX_BYTES))
    }

    async fn site_info(&self) -> Result<SiteInfo, MoodleError> {
        if let Ok(guard) = self.site_info_cache.lock() {
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }

        let raw = self
            .backend
            .call_rest("core_webservice_get_site_info", &[])
            .await?;
        let parsed: SiteInfo =
            serde_json::from_value(raw).map_err(|err| MoodleError::Decode(err.to_string()))?;

        if let Ok(mut guard) = self.site_info_cache.lock() {
            *guard = Some(parsed.clone());
        }

        Ok(parsed)
    }

    async fn call_checked(
        &self,
        function: &str,
        params: &[(String, String)],
    ) -> Result<Value, MoodleError> {
        let info = self.site_info().await?;
        if !info.supports_function(function) {
            return Err(MoodleError::FunctionUnavailable {
                function: function.to_string(),
            });
        }
        self.backend.call_rest(function, params).await
    }

    async fn handle_get_site_info(&self) -> Result<String, MoodleError> {
        let info = self.site_info().await?;
        let summary = json!({
            "sitename": info.sitename,
            "siteurl": info.siteurl,
            "release": info.release,
            "userid": info.userid,
            "username": info.username,
            "fullname": info.fullname,
            "downloadfiles_enabled": info.downloadfiles != 0,
            "available_function_count": info.functions.len(),
        });
        format_json(&summary)
    }

    async fn handle_list_courses(&self, args: &Value) -> Result<String, MoodleError> {
        let status = args
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("all");

        let info = self.site_info().await?;
        let raw = self
            .call_checked(
                "core_enrol_get_users_courses",
                &[("userid".to_string(), info.userid.to_string())],
            )
            .await?;

        let courses = raw.as_array().cloned().unwrap_or_default();
        let now_hint = courses
            .iter()
            .filter_map(|c| c.get("lastaccess").and_then(Value::as_i64))
            .max()
            .unwrap_or(0);

        let mapped: Vec<Value> = courses
            .into_iter()
            .filter(|c| matches_course_status(c, status, now_hint))
            .map(|c| {
                let summary = c
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, 1024))
                    .unwrap_or_default();
                json!({
                    "id": c.get("id"),
                    "shortname": c.get("shortname"),
                    "fullname": c.get("fullname"),
                    "visible": c.get("visible"),
                    "startdate": c.get("startdate"),
                    "enddate": c.get("enddate"),
                    "completed": c.get("completed"),
                    "progress": c.get("progress"),
                    "summary": summary,
                })
            })
            .collect();

        format_json(&json!({ "count": mapped.len(), "courses": mapped }))
    }

    async fn handle_get_course_contents(&self, args: &Value) -> Result<String, MoodleError> {
        let course_id = required_u64(args, "course_id")?;
        let section_filter = args.get("section_number").and_then(Value::as_u64);
        let include_descriptions = args
            .get("include_descriptions")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let mut params = vec![("courseid".to_string(), course_id.to_string())];
        if let Some(section_num) = section_filter {
            params.push(("options[0][name]".to_string(), "sectionnumber".to_string()));
            params.push(("options[0][value]".to_string(), section_num.to_string()));
        }

        let raw = self
            .call_checked("core_course_get_contents", &params)
            .await?;
        let sections = raw.as_array().cloned().unwrap_or_default();

        let formatted_sections: Vec<Value> = sections
            .into_iter()
            .map(|sec| {
                let summary = if include_descriptions {
                    sec.get("summary")
                        .and_then(Value::as_str)
                        .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                        .unwrap_or_default()
                } else {
                    String::new()
                };

                let modules: Vec<Value> = sec
                    .get("modules")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|m| {
                        let description = if include_descriptions {
                            m.get("description")
                                .and_then(Value::as_str)
                                .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };

                        let files: Vec<Value> = m
                            .get("contents")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|f| {
                                json!({
                                    "type": f.get("type"),
                                    "filename": f.get("filename"),
                                    "filesize": f.get("filesize"),
                                    "fileurl": f.get("fileurl"),
                                    "mimetype": f.get("mimetype"),
                                    "timemodified": f.get("timemodified"),
                                })
                            })
                            .collect();

                        json!({
                            "id": m.get("id"),
                            "instance": m.get("instance"),
                            "name": m.get("name"),
                            "modname": m.get("modname"),
                            "url": m.get("url"),
                            "description": description,
                            "contents": files,
                        })
                    })
                    .collect();

                json!({
                    "id": sec.get("id"),
                    "section": sec.get("section"),
                    "name": sec.get("name"),
                    "summary": summary,
                    "modules": modules,
                })
            })
            .collect();

        format_json(&json!({
            "course_id": course_id,
            "sections": formatted_sections,
        }))
    }

    async fn handle_get_course_pages(&self, args: &Value) -> Result<String, MoodleError> {
        let course_id = required_u64(args, "course_id")?;
        let raw = self
            .call_checked(
                "mod_page_get_pages_by_courses",
                &[("courseids[0]".to_string(), course_id.to_string())],
            )
            .await?;

        let pages: Vec<Value> = raw
            .get("pages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                let intro = p
                    .get("intro")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                    .unwrap_or_default();
                let content = p
                    .get("content")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                    .unwrap_or_default();
                json!({
                    "id": p.get("id"),
                    "coursemodule": p.get("coursemodule"),
                    "name": p.get("name"),
                    "timemodified": p.get("timemodified"),
                    "intro": intro,
                    "content": content,
                })
            })
            .collect();

        format_json(&json!({
            "course_id": course_id,
            "count": pages.len(),
            "pages": pages,
        }))
    }

    async fn handle_list_assignments(&self, args: &Value) -> Result<String, MoodleError> {
        let mut params = Vec::new();
        if let Some(course_id) = args.get("course_id").and_then(Value::as_u64) {
            params.push(("courseids[0]".to_string(), course_id.to_string()));
        } else {
            let info = self.site_info().await?;
            let enrolled = self
                .call_checked(
                    "core_enrol_get_users_courses",
                    &[("userid".to_string(), info.userid.to_string())],
                )
                .await?;
            let course_ids: Vec<u64> = enrolled
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| c.get("completed").and_then(Value::as_bool) != Some(true))
                .filter_map(|c| c.get("id").and_then(Value::as_u64))
                .take(25)
                .collect();

            for (idx, id) in course_ids.iter().enumerate() {
                params.push((format!("courseids[{idx}]"), id.to_string()));
            }
        }

        let raw = self
            .call_checked("mod_assign_get_assignments", &params)
            .await?;

        let courses: Vec<Value> = raw
            .get("courses")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|course| {
                let assignments: Vec<Value> = course
                    .get("assignments")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| {
                        let intro = a
                            .get("intro")
                            .and_then(Value::as_str)
                            .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                            .unwrap_or_default();
                        json!({
                            "id": a.get("id"),
                            "cmid": a.get("cmid"),
                            "name": a.get("name"),
                            "duedate": a.get("duedate"),
                            "cutoffdate": a.get("cutoffdate"),
                            "allowsubmissionsfromdate": a.get("allowsubmissionsfromdate"),
                            "grade": a.get("grade"),
                            "intro": intro,
                            "introattachments": a.get("introattachments"),
                        })
                    })
                    .collect();

                json!({
                    "course_id": course.get("id"),
                    "shortname": course.get("shortname"),
                    "fullname": course.get("fullname"),
                    "assignments": assignments,
                })
            })
            .collect();

        format_json(&json!({ "courses": courses }))
    }

    async fn handle_get_assignment_status(&self, args: &Value) -> Result<String, MoodleError> {
        let assign_id = required_u64(args, "assignment_id")?;
        let raw = self
            .call_checked(
                "mod_assign_get_submission_status",
                &[("assignid".to_string(), assign_id.to_string())],
            )
            .await?;

        let last_attempt = raw.get("lastattempt");
        let submission = last_attempt.and_then(|la| la.get("submission"));
        let feedback = raw.get("feedback");
        let feedback_comments: Vec<Value> = feedback
            .and_then(|fb| fb.get("plugins"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|plugin| {
                let plugin_type = plugin.get("type").and_then(Value::as_str)?;
                let editor_text: Vec<String> = plugin
                    .get("editorfields")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|ef| ef.get("text").and_then(Value::as_str))
                    .map(|html| sanitize_html(html, DEFAULT_FIELD_MAX_BYTES))
                    .filter(|text| !text.is_empty())
                    .collect();
                let files: Vec<Value> = plugin
                    .get("fileareas")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .flat_map(|area| {
                        area.get("files")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();

                if editor_text.is_empty() && files.is_empty() {
                    None
                } else {
                    Some(json!({
                        "type": plugin_type,
                        "text": editor_text,
                        "files": files,
                    }))
                }
            })
            .collect();

        let summary = json!({
            "assignment_id": assign_id,
            "submission_status": submission.and_then(|s| s.get("status")),
            "submission_timemodified": submission.and_then(|s| s.get("timemodified")),
            "grading_status": last_attempt.and_then(|la| la.get("gradingstatus")),
            "locked": last_attempt.and_then(|la| la.get("locked")),
            "can_submit": last_attempt.and_then(|la| la.get("cansubmit")),
            "grade_for_display": feedback.and_then(|fb| fb.get("gradefordisplay")),
            "graded_date": feedback.and_then(|fb| fb.get("gradeddate")),
            "feedback_plugins": feedback_comments,
        });

        format_json(&summary)
    }

    async fn handle_list_upcoming_events(&self) -> Result<String, MoodleError> {
        let raw = self
            .call_checked("core_calendar_get_calendar_upcoming_view", &[])
            .await?;

        let events: Vec<Value> = raw
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|e| {
                let description = e
                    .get("description")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, 2048))
                    .unwrap_or_default();
                json!({
                    "id": e.get("id"),
                    "name": e.get("name"),
                    "eventtype": e.get("eventtype"),
                    "modulename": e.get("modulename"),
                    "instance": e.get("instance"),
                    "timestart": e.get("timestart"),
                    "timeduration": e.get("timeduration"),
                    "course_id": e.get("course").and_then(|c| c.get("id")),
                    "course_name": e.get("course").and_then(|c| c.get("fullname")),
                    "url": e.get("url"),
                    "description": description,
                })
            })
            .collect();

        format_json(&json!({ "count": events.len(), "events": events }))
    }

    async fn handle_list_forums(&self, args: &Value) -> Result<String, MoodleError> {
        let course_id = required_u64(args, "course_id")?;
        let raw = self
            .call_checked(
                "mod_forum_get_forums_by_courses",
                &[("courseids[0]".to_string(), course_id.to_string())],
            )
            .await?;

        let forums: Vec<Value> = raw
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|f| {
                let intro = f
                    .get("intro")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, 2048))
                    .unwrap_or_default();
                json!({
                    "id": f.get("id"),
                    "cmid": f.get("cmid"),
                    "name": f.get("name"),
                    "type": f.get("type"),
                    "numdiscussions": f.get("numdiscussions"),
                    "intro": intro,
                })
            })
            .collect();

        format_json(&json!({
            "course_id": course_id,
            "count": forums.len(),
            "forums": forums,
        }))
    }

    async fn handle_list_forum_discussions(&self, args: &Value) -> Result<String, MoodleError> {
        let forum_id = required_u64(args, "forum_id")?;
        let page = args.get("page").and_then(Value::as_u64).unwrap_or(0);
        let per_page = args
            .get("per_page")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, 50);

        let raw = self
            .call_checked(
                "mod_forum_get_forum_discussions",
                &[
                    ("forumid".to_string(), forum_id.to_string()),
                    ("page".to_string(), page.to_string()),
                    ("perpage".to_string(), per_page.to_string()),
                ],
            )
            .await?;

        let discussions: Vec<Value> = raw
            .get("discussions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|d| {
                let message = d
                    .get("message")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                    .unwrap_or_default();
                json!({
                    "discussion_id": d.get("discussion"),
                    "name": d.get("name"),
                    "subject": d.get("subject"),
                    "author": d.get("userfullname"),
                    "created": d.get("created"),
                    "timemodified": d.get("timemodified"),
                    "numreplies": d.get("numreplies"),
                    "pinned": d.get("pinned"),
                    "message": message,
                })
            })
            .collect();

        format_json(&json!({
            "forum_id": forum_id,
            "page": page,
            "count": discussions.len(),
            "discussions": discussions,
        }))
    }

    async fn handle_get_forum_discussion_posts(&self, args: &Value) -> Result<String, MoodleError> {
        let discussion_id = required_u64(args, "discussion_id")?;
        let raw = self
            .call_checked(
                "mod_forum_get_discussion_posts",
                &[("discussionid".to_string(), discussion_id.to_string())],
            )
            .await?;

        let posts: Vec<Value> = raw
            .get("posts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                let message = p
                    .get("message")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_html(s, DEFAULT_FIELD_MAX_BYTES))
                    .unwrap_or_default();
                let attachments: Vec<Value> = p
                    .get("attachments")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| {
                        json!({
                            "filename": a.get("filename"),
                            "filesize": a.get("filesize"),
                            "url": a.get("url").or_else(|| a.get("urls").and_then(|u| u.get("export"))),
                            "mimetype": a.get("mimetype"),
                        })
                    })
                    .collect();

                json!({
                    "id": p.get("id"),
                    "parentid": p.get("parentid"),
                    "subject": p.get("subject"),
                    "author": p.get("author").and_then(|a| a.get("fullname")),
                    "timecreated": p.get("timecreated"),
                    "message": message,
                    "attachments": attachments,
                })
            })
            .collect();

        format_json(&json!({
            "discussion_id": discussion_id,
            "count": posts.len(),
            "posts": posts,
        }))
    }

    async fn handle_download_resource(&self, args: &Value) -> Result<String, MoodleError> {
        if self.availability != ToolAvailability::LocalWithDownloads {
            return Err(MoodleError::DisabledInRemoteMode("moodle_download_resource"));
        }

        let info = self.site_info().await?;
        if info.downloadfiles == 0 {
            return Err(MoodleError::DownloadDisabled);
        }

        let Some(url) = args.get("url").and_then(Value::as_str) else {
            return Err(MoodleError::InvalidArguments(
                "missing required string argument 'url'".to_string(),
            ));
        };
        let filename = args.get("filename").and_then(Value::as_str);

        let outcome = self.backend.download_resource(url, filename).await?;
        format_json(&outcome)
    }
}

fn tool_def(
    name: &'static str,
    description: &'static str,
    input_schema: Value,
    read_only: bool,
    include_annotations: bool,
) -> ToolDefinition {
    let annotations = include_annotations.then_some(ToolAnnotations {
        read_only_hint: read_only,
        destructive_hint: false,
        idempotent_hint: read_only,
        open_world_hint: true,
    });

    ToolDefinition {
        name,
        description,
        input_schema,
        annotations,
    }
}

fn required_u64(args: &Value, key: &str) -> Result<u64, MoodleError> {
    let Some(value) = args.get(key).and_then(Value::as_u64) else {
        return Err(MoodleError::InvalidArguments(format!(
            "missing or invalid integer argument '{key}'"
        )));
    };
    if value == 0 {
        return Err(MoodleError::InvalidArguments(format!(
            "argument '{key}' must be a positive integer"
        )));
    }
    Ok(value)
}

fn matches_course_status(course: &Value, status: &str, reference_ts: i64) -> bool {
    if status == "all" {
        return true;
    }

    let completed = course.get("completed").and_then(Value::as_bool).unwrap_or(false);
    let start = course.get("startdate").and_then(Value::as_i64).unwrap_or(0);
    let end = course.get("enddate").and_then(Value::as_i64).unwrap_or(0);

    match status {
        "past" => completed || (end > 0 && reference_ts > 0 && end < reference_ts),
        "future" => start > 0 && reference_ts > 0 && start > reference_ts,
        "inprogress" => {
            !completed
                && (end == 0 || reference_ts == 0 || end >= reference_ts)
                && (start == 0 || reference_ts == 0 || start <= reference_ts)
        }
        _ => true,
    }
}

fn format_json<T>(value: &T) -> Result<String, MoodleError>
where
    T: Serialize,
{
    serde_json::to_string_pretty(value).map_err(|err| MoodleError::Decode(err.to_string()))
}
