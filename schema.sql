INSERT INTO role_permissions (
  role_id,
  permission_level,
  can_issue_warnings,
  can_create_member_service_report,
  can_submit_tx
) VALUES
  -- الملاك
  ('1532855006393405592', 'OWNER', TRUE, TRUE, TRUE),
  ('1556264729817915422', 'CO_OWNER', TRUE, TRUE, TRUE),

  -- الإدارة العليا (مسؤول الإدارة العليا، تيم وان، تيم تو، تيم ثري، إدارة عليا)
  ('1532855018972250133', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855021690159276', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855022994591975', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855024755937410', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1558412133602037780', 'UPPER_ADMIN', FALSE, FALSE, TRUE),

  -- الإنذارات / الإدارة الوسطى (مسؤول إدارة، نائب مسؤول إدارة، مشرف إدارة، أدمن مينجمنت، ديركتور، إكسكيوتف، كونسل، كومندر، هيد أدمن)
  ('1532855031131406556', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855033446535348', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855036386738417', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855055399780393', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855056678785134', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855058054516848', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855060210385007', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855061678653470', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855063008120998', 'MID_ADMIN', FALSE, FALSE, TRUE),

  -- الإدارة الصغرى (سوبر أدمن، أدمن، سبوفر، أوبريتور، ميدكتور، ترستد، مود/تريل، سبورت، ستاف)
  ('1532855067164545226', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855068548927680', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855070570578180', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855071937663256', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855073917632592', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855075511210015', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855076975018137', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855079986663424', 'LOWER_ADMIN', FALSE, FALSE, TRUE),

  -- الرقابة (مسؤول الرقابة، نائب مسؤول الرقابة: تقارير وحالات الرقابة مثل هاك وغيرها + إنذارات)
  ('1532855108801531996', 'SUPERVISION', TRUE, FALSE, TRUE),
  ('1532855111204868156', 'SUPERVISION', TRUE, FALSE, TRUE),

  -- الباندات فقط (Ban Team و Ban Manager)
  ('1532855154489950269', 'BAN_ONLY', FALSE, FALSE, FALSE),
  ('1532855152732540928', 'BAN_ONLY', FALSE, FALSE, FALSE)
ON CONFLICT (role_id) DO UPDATE SET
  permission_level = EXCLUDED.permission_level,
  can_issue_warnings = EXCLUDED.can_issue_warnings,
  can_create_member_service_report = EXCLUDED.can_create_member_service_report,
  can_submit_tx = EXCLUDED.can_submit_tx,
  updated_at = NOW();
